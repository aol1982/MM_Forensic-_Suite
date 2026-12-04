"""Autenticación por token compartido entre la interfaz y el motor.

El motor solo escucha en 127.0.0.1, pero cualquier proceso local (o una página
web maliciosa abierta en el navegador) podría intentar hablarle. Por eso cada
petición debe llevar el token que la interfaz recibió al lanzar el sidecar.
"""
from __future__ import annotations

import secrets

from fastapi import Header, HTTPException, WebSocket, status


def build_token_dependency(expected: str):
    async def require_token(authorization: str | None = Header(default=None)) -> None:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Token ausente")
        if not secrets.compare_digest(authorization[7:], expected):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Token inválido")

    return require_token


async def verify_ws_token(websocket: WebSocket, expected: str) -> bool:
    """Los navegadores no permiten cabeceras en WebSocket: el token va en la query."""
    token = websocket.query_params.get("token", "")
    if not token or not secrets.compare_digest(token, expected):
        await websocket.close(code=4401)
        return False
    return True
