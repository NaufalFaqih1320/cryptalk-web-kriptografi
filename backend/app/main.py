from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import settings
from app.database import Base, engine
from app.routers import auth, conversations, files, audit

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.app_name,
    description="Backend relay untuk aplikasi pesan terenkripsi CRYPTALK.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(conversations.router)
app.include_router(files.router)
app.include_router(audit.router)

@app.get("/")
def root():
    return {"app": "CRYPTALK", "status": "running", "docs": "/docs"}

@app.get("/health")
def health():
    return {"status": "ok"}
