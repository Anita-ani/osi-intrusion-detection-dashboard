from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

from app.routes import logs
from app.database import Base, engine

# Create database tables
Base.metadata.create_all(bind=engine)

# Initialize FastAPI app
app = FastAPI(
    title="OSI-Aware Intrusion Detection Dashboard",
    description="Upload and classify security logs based on OSI layers",
    version="1.0.0"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")

# Include log processing API routes
app.include_router(logs.router, prefix="/logs", tags=["Log Processing"])

# Serve index.html from static folder
@app.get("/")
async def serve_dashboard():
    return FileResponse("static/index.html")
