from fastapi import APIRouter, WebSocket, WebSocketDisconnect, HTTPException, BackgroundTasks, Query, UploadFile, File
from fastapi.responses import JSONResponse
from typing import List, Optional
import asyncio
import numpy as np
import time
import structlog

from app.core.config import settings
from app.schemas.detection import DetectionRequest, DetectionResponse, AlertResponse, ThreatIntelRequest, ThreatIntelResponse
from app.schemas.system import SystemStats, EngineStatus, HealthResponse, ModelStatus, SettingsUpdate
from app.services.packet_capture import PacketCaptureEngine
from app.services.pcap_analyzer import PcapAnalyzer, PcapAnalysisResult

logger = structlog.get_logger(__name__)
router = APIRouter()
engine: Optional[PacketCaptureEngine] = None
pcap_analyzer = PcapAnalyzer()
active_connections: List[WebSocket] = []
last_broadcast_packet_index = 0
last_broadcast_alert_index = 0

async def _broadcast_loop():
    global last_broadcast_packet_index, last_broadcast_alert_index
    while True:
        try:
            if engine:
                if len(engine.packet_buffer) > last_broadcast_packet_index:
                    new_packets = list(engine.packet_buffer)[last_broadcast_packet_index:]
                    last_broadcast_packet_index = len(engine.packet_buffer)
                    for pkt in new_packets:
                        await broadcast_packet(pkt)

                if len(engine.alert_history) > last_broadcast_alert_index:
                    new_alerts = list(engine.alert_history)[last_broadcast_alert_index:]
                    last_broadcast_alert_index = len(engine.alert_history)
                    for alert in new_alerts:
                        await broadcast_alert(alert)

                await broadcast_stats()
            await asyncio.sleep(0.25)
        except Exception as e:
            logger.error("broadcast_loop_error", error=str(e))
            await asyncio.sleep(1)

@router.on_event("startup")
async def startup_event():
    global engine
    engine = PacketCaptureEngine(alert_callback=broadcast_alert)
    await engine.threat_intel.initialize()
    try:
        engine.anomaly_detector.load_models()
        engine.sequence_model.load_models()
        logger.info("ml_models_loaded", iforest=engine.anomaly_detector.is_trained, sequence=engine.sequence_model.is_trained)
    except Exception as e:
        logger.error("ml_init_failed", error=str(e))
    if not engine.anomaly_detector.is_trained:
        engine._generate_synthetic_training_data()
    asyncio.create_task(_broadcast_loop())
    logger.info("startup_complete")

@router.on_event("shutdown")
async def shutdown_event():
    global engine
    if engine:
        engine.stop()
        await engine.threat_intel.close()
        logger.info("shutdown_complete")

@router.get("/health", response_model=HealthResponse)
async def health_check():
    global engine
    return HealthResponse(
        status="healthy",
        version=settings.VERSION,
        models_loaded=engine.anomaly_detector.is_trained if engine else False,
        capture_active=engine.is_running if engine else False,
    )

@router.get("/status", response_model=EngineStatus)
async def get_status():
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    return EngineStatus(**engine.get_status())

@router.post("/detect", response_model=DetectionResponse)
async def detect_anomaly(request: DetectionRequest):
    global engine
    if not engine or not engine.anomaly_detector.is_trained:
        raise HTTPException(status_code=503, detail="Models not ready")
    
    features = np.array(request.features, dtype=np.float32)
    if features.shape[-1] > settings.FEATURE_COUNT:
        features = features[: settings.FEATURE_COUNT]
    elif features.shape[-1] < settings.FEATURE_COUNT:
        features = np.pad(features, (0, settings.FEATURE_COUNT - features.shape[-1]))
    result = engine.anomaly_detector.predict_single(features)
    explanation = engine.explainer.explain_prediction(features, result)
    
    return DetectionResponse(
        is_anomaly=result['is_anomaly'],
        score=result['score'],
        confidence=result['confidence'],
        threshold=result['threshold'],
        explanation=explanation,
        supervised_prob=result.get('supervised_prob'),
    )

@router.get("/alerts", response_model=List[AlertResponse])
async def get_alerts(limit: int = Query(100, ge=1, le=1000)):
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    alerts = list(engine.alert_history)[-limit:]
    return [AlertResponse(**alert) for alert in alerts]

@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: str):
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    for alert in engine.alert_history:
        if alert['id'] == alert_id:
            alert['acknowledged'] = True
            alert['acknowledged_at'] = time.time()
            return {"status": "acknowledged"}
    raise HTTPException(status_code=404, detail="Alert not found")

@router.get("/stats", response_model=SystemStats)
async def get_system_stats():
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    stats = engine.stats.copy()
    stats['uptime'] = time.time() - stats.get('start_time', time.time())
    return SystemStats(**stats)

@router.get("/threat-intel/{ip}", response_model=ThreatIntelResponse)
async def lookup_threat_intel(ip: str):
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    result = await engine.threat_intel.enrich_ip(ip)
    return ThreatIntelResponse(**result)

@router.post("/capture/start")
async def start_capture(background_tasks: BackgroundTasks):
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    if engine.is_running:
        return {"status": "already_running"}
    
    async def run_capture():
        engine.start()
    
    background_tasks.add_task(run_capture)
    return {"status": "starting"}

@router.post("/capture/stop")
async def stop_capture():
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    engine.stop()
    return {"status": "stopped"}

@router.get("/models", response_model=List[ModelStatus])
async def get_model_status():
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    return [
        ModelStatus(name="anomaly_detector", is_trained=engine.anomaly_detector.is_trained),
        ModelStatus(name="sequence_model", is_trained=engine.sequence_model.is_trained),
        ModelStatus(name="threat_intel", is_trained=True),
    ]

@router.get("/interfaces")
async def list_interfaces():
    try:
        from scapy.all import get_if_list
        return {"interfaces": get_if_list()}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list interfaces: {e}")

@router.post("/settings")
async def update_settings(payload: SettingsUpdate):
    if payload.virustotal_api_key is not None:
        settings.VIRUSTOTAL_API_KEY = payload.virustotal_api_key
    if payload.abuseipdb_api_key is not None:
        settings.ABUSEIPDB_API_KEY = payload.abuseipdb_api_key
    if payload.interface is not None:
        settings.INTERFACE = payload.interface
    if payload.enable_auto_block is not None:
        settings.ENABLE_AUTO_BLOCK = payload.enable_auto_block
    return {"status": "updated", "settings": {
        "virustotal_api_key": "***" if settings.VIRUSTOTAL_API_KEY else None,
        "abuseipdb_api_key": "***" if settings.ABUSEIPDB_API_KEY else None,
        "interface": settings.INTERFACE,
        "enable_auto_block": settings.ENABLE_AUTO_BLOCK,
    }}

@router.post("/analysis/pcap/upload")
async def upload_pcap(file: UploadFile = File(...)):
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Empty file upload")
    
    max_size = 200 * 1024 * 1024
    if len(content) > max_size:
        raise HTTPException(status_code=413, detail=f"File too large. Max size: {max_size} bytes")
    
    try:
        await pcap_analyzer.initialize()
        result = pcap_analyzer.analyze_bytes(content, filename=file.filename or "upload.pcap")
        result_dict = result.to_dict()
        
        engine.stats['total_packets'] += result.total_packets
        engine.stats['anomalies_detected'] += len(result.anomalies)
        
        return {
            "file_id": result_dict["file_id"],
            "filename": result_dict["filename"],
            "total_packets": result_dict["total_packets"],
            "anomaly_count": result_dict["anomaly_count"],
            "completed_at": result_dict["completed_at"],
            "error": result_dict["error"],
        }
    except Exception as e:
        logger.error("pcap_upload_analysis_failed", error=str(e))
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@router.get("/analysis/pcap/{file_id}")
async def get_pcap_analysis(file_id: str):
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    
    result = pcap_analyzer.get_result(file_id)
    if not result:
        raise HTTPException(status_code=404, detail="Analysis result not found")
    return result

@router.get("/analysis/pcap")
async def list_pcap_analyses(limit: int = Query(50, ge=1, le=200)):
    global engine
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    
    results = []
    for file_id, result in pcap_analyzer.results.items():
        if len(results) >= limit:
            break
        r = result.to_dict()
        results.append({
            "file_id": r["file_id"],
            "filename": r["filename"],
            "total_packets": r["total_packets"],
            "anomaly_count": r["anomaly_count"],
            "completed_at": r["completed_at"],
            "error": r["error"],
        })
    return results

@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_connections.append(websocket)
    logger.info("websocket_connected", connections=len(active_connections))
    try:
        while True:
            data = await websocket.receive_text()
            await handle_ws_message(websocket, data)
    except WebSocketDisconnect:
        active_connections.remove(websocket)
        logger.info("websocket_disconnected", connections=len(active_connections))
    except Exception as e:
        logger.error("websocket_error", error=str(e))
        if websocket in active_connections:
            active_connections.remove(websocket)

async def handle_ws_message(websocket: WebSocket, data: str):
    import json
    try:
        message = json.loads(data)
        if message.get('type') == 'ping':
            await websocket.send_json({'type': 'pong'})
        elif message.get('type') == 'start_capture':
            global engine
            if engine and not engine.is_running:
                engine.start()
                await websocket.send_json({'type': 'status', 'data': engine.get_status()})
    except Exception as e:
        logger.error("ws_message_error", error=str(e))

async def broadcast_alert(alert: dict):
    message = {'type': 'alert', 'data': alert}
    disconnected = []
    for connection in active_connections:
        try:
            await connection.send_json(message)
        except Exception as e:
            logger.error("ws_broadcast_failed", error=str(e))
            disconnected.append(connection)
    
    for conn in disconnected:
        if conn in active_connections:
            active_connections.remove(conn)

async def broadcast_packet(packet_summary: dict):
    message = {'type': 'packet', 'data': packet_summary}
    disconnected = []
    for connection in active_connections:
        try:
            await connection.send_json(message)
        except Exception as e:
            logger.error("ws_broadcast_failed", error=str(e))
            disconnected.append(connection)
    
    for conn in disconnected:
        if conn in active_connections:
            active_connections.remove(conn)

async def broadcast_stats():
    global engine
    if not engine or not active_connections:
        return
    stats = engine.get_status()
    message = {'type': 'stats', 'data': stats}
    disconnected = []
    for connection in active_connections:
        try:
            await connection.send_json(message)
        except Exception as e:
            disconnected.append(connection)
    for conn in disconnected:
        if conn in active_connections:
            active_connections.remove(conn)
