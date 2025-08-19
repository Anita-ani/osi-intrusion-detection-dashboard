from fastapi import APIRouter, UploadFile, File, Depends, Query, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import Optional
from app.database import SessionLocal, LogEntry
from utils.classify import classify_osi_layer
import csv
import io
from datetime import datetime

router = APIRouter()

# Dependency to get DB session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Upload CSV and classify logs
@router.post("/upload")
async def upload_log(file: UploadFile = File(...), db: Session = Depends(get_db)):
    try:
        content = await file.read()
        decoded = content.decode("utf-8")
        reader = csv.DictReader(io.StringIO(decoded))
        results = []

        for row in reader:
            description = row.get("description", "")
            layer = classify_osi_layer(description)

            # Try parsing the timestamp safely
            raw_ts = row.get("timestamp", "")
            try:
                timestamp = datetime.fromisoformat(raw_ts)
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Invalid timestamp format: {raw_ts}")

            entry = LogEntry(
                timestamp=timestamp,
                source_ip=row.get("source_ip", ""),
                destination_ip=row.get("destination_ip", ""),
                description=description,
                osi_layer=layer
            )

            db.add(entry)
            db.commit()
            db.refresh(entry)

            results.append({
                "id": entry.id,
                "timestamp": entry.timestamp,
                "source_ip": entry.source_ip,
                "destination_ip": entry.destination_ip,
                "description": entry.description,
                "osi_layer": entry.osi_layer
            })

        return {"logs": results}

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Upload failed: {str(e)}")


# Filter logs
@router.get("/")
def get_logs(
    layer: Optional[str] = Query(None, description="Filter by OSI layer"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db)
):
    query = db.query(LogEntry)

    if layer:
        query = query.filter(LogEntry.osi_layer == layer)
    if source_ip:
        query = query.filter(LogEntry.source_ip == source_ip)

    logs = query.offset(skip).limit(limit).all()

    return {
        "count": len(logs),
        "logs": [
            {
                "id": log.id,
                "timestamp": log.timestamp,
                "source_ip": log.source_ip,
                "destination_ip": log.destination_ip,
                "description": log.description,
                "osi_layer": log.osi_layer
            }
            for log in logs
        ]
    }


# Alias for /analytics/osi-summary
@router.get("/analytics/osi-summary")
def get_osi_summary_alias(db: Session = Depends(get_db)):
    summary = (
        db.query(LogEntry.osi_layer, func.count(LogEntry.id))
        .group_by(LogEntry.osi_layer)
        .all()
    )
    return {"summary": {layer: count for layer, count in summary}}


# Alias for /analytics/top-sources
@router.get("/analytics/top-sources")
def get_top_sources_alias(limit: int = 5, db: Session = Depends(get_db)):
    sources = (
        db.query(LogEntry.source_ip, func.count(LogEntry.id).label("count"))
        .group_by(LogEntry.source_ip)
        .order_by(func.count(LogEntry.id).desc())
        .limit(limit)
        .all()
    )

    return {
        "top_sources": [
            {"source_ip": ip, "count": count} for ip, count in sources
        ]
    }


# Alias for /analytics/time-trends
@router.get("/analytics/time-trends")
def get_time_trends_alias(db: Session = Depends(get_db)):
    trend_data = (
        db.query(
            func.date(LogEntry.timestamp).label("date"),
            LogEntry.osi_layer,
            func.count(LogEntry.id)
        )
        .group_by(func.date(LogEntry.timestamp), LogEntry.osi_layer)
        .order_by("date")
        .all()
    )

    trend = {}
    for date, layer, count in trend_data:
        date_str = date.strftime("%Y-%m-%d")
        if date_str not in trend:
            trend[date_str] = {}
        trend[date_str][layer] = count

    return {"trend": trend}


# Alias for /logs/recent
@router.get("/logs/recent")
def get_recent_logs(limit: int = 10, db: Session = Depends(get_db)):
    logs = db.query(LogEntry).offset(0).limit(limit).all()

    return {
        "count": len(logs),
        "logs": [
            {
                "id": log.id,
                "timestamp": log.timestamp,
                "source_ip": log.source_ip,
                "destination_ip": log.destination_ip,
                "description": log.description,
                "osi_layer": log.osi_layer
            }
            for log in logs
        ]
    }
