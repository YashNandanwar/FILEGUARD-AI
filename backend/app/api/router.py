from fastapi import APIRouter
from app.api.endpoints import scan, dashboard, settings, threats, engines

api_router = APIRouter()

api_router.include_router(scan.router)
api_router.include_router(dashboard.router)
api_router.include_router(settings.router)
api_router.include_router(threats.router)
api_router.include_router(engines.router)
