
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.security.url_analyzer import analyze_url


# Create FastAPI application
app = FastAPI(
    title="SafeNet Sentinel",
    description="AI-powered security threat detection system",
    version="1.0.0"
)

# Allow requests from the VS Code Live Server frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5500"],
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


# URL security analysis
@app.post("/analyze")
def analyze(request: URLRequest):

    result = analyze_url(request.url)

    return result
