
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.security.url_analyzer import analyze_url


# Create FastAPI application
app = FastAPI(
    title="SafeNet Sentinel",
    description="Digital Security Agent - B/STACK RAG-A-THON 2026",
    version="1.0.0"
)


# Allow requests from local and deployed frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "https://safenet-sentinel-frontend-ccrq.vercel.app"
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


# Define the request format
class URLRequest(BaseModel):
    url: str


# Homepage
@app.get("/")
def home():
    return {
        "message": "Welcome to SafeNet Sentinel!",
        "project": "B/STACK RAG-A-THON 2026",
        "team": "Hallucination Nation",
        "status": "Backend is running"
    }


# Health check
@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "SafeNet Sentinel Backend"
    }


# Analyze URL
@app.post("/analyze")
def analyze(request: URLRequest):
    result = analyze_url(request.url)
    return result
