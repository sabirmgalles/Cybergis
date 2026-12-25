from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from app import auth
from app.database import SessionLocal
from app.ws_manager import manager

router = APIRouter()


@router.websocket("/ws/live")
async def live_feed(websocket: WebSocket):
    """Flux temps reel: diffuse les mises a jour de risque et les nouvelles
    alertes des que l'API les traite (nouvelle vulnerabilite, nouvelle
    attaque, jitter simule). Le token JWT est passe en query string
    (?token=...) car les navigateurs ne permettent pas d'en-tetes custom
    sur les WebSocket."""
    db = SessionLocal()
    try:
        auth.get_current_user(websocket.query_params.get("token", ""), db)
    except HTTPException:
        await websocket.close(code=1008)
        return
    finally:
        db.close()
    await manager.connect(websocket)
    try:
        while True:
            # Le client n'a rien a envoyer ; on garde la connexion ouverte.
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
