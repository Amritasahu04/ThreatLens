from fastapi import FastAPI

app = FastAPI(
    title="ThreatLens",
    description="Web Application Vulnerability Scanner",
    version="0.1.0"
)


@app.get("/")
async def root():
    return {
        "application": "ThreatLens",
        "version": "0.1.0",
        "status": "online"
    }


@app.get("/health")
async def health_check():
    return {"status": "healthy"}