from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import desc, func
from datetime import datetime, timedelta
from app.database.session import get_db
from app.models.scan import Scan
from app.schemas.stats import DashboardStats, ActivityDay, DistributionStats

router = APIRouter(prefix="/dashboard", tags=["Dashboard Statistics"])

@router.get("/stats", response_model=DashboardStats)
def get_dashboard_stats(db: Session = Depends(get_db)):
    """
    Computes real, persistent dashboard metrics from actual scan records.
    Returns 0/empty states if no files have been scanned yet.
    """
    total_scanned = db.query(Scan).count()
    
    # Classification counts based on actual risk scores
    safe_files = db.query(Scan).filter(Scan.risk_score < 20, Scan.integrity_status != "CORRUPTED").count()
    suspicious_files = db.query(Scan).filter(Scan.risk_score >= 20, Scan.risk_score < 50).count()
    threats_detected = db.query(Scan).filter(Scan.risk_score >= 50).count()
    corrupted_files = db.query(Scan).filter(Scan.integrity_status == "CORRUPTED").count()

    # 7-day scan activity timeline
    today = datetime.utcnow().date()
    activity_days = []
    
    for i in range(6, -1, -1):
        day = today - timedelta(days=i)
        next_day = day + timedelta(days=1)
        
        day_scans = db.query(Scan).filter(
            Scan.scan_timestamp >= datetime.combine(day, datetime.min.time()),
            Scan.scan_timestamp < datetime.combine(next_day, datetime.min.time())
        ).all()

        scans_count = len(day_scans)
        threats_count = sum(1 for s in day_scans if s.risk_score >= 50)
        safe_count = sum(1 for s in day_scans if s.risk_score < 20)

        activity_days.append(
            ActivityDay(
                date=day.strftime("%b %d"),
                scans=scans_count,
                threats=threats_count,
                safe=safe_count
            )
        )

    # Security Distribution Donut Data
    distribution = DistributionStats(
        safe=safe_files,
        suspicious=suspicious_files,
        malicious=threats_detected,
        corrupted=corrupted_files
    )

    # Recent scans (latest 5)
    recent_records = db.query(Scan).order_by(desc(Scan.scan_timestamp)).limit(5).all()
    recent_list = [
        {
            "id": s.id,
            "file_name": s.file_name,
            "detected_file_type": s.detected_file_type,
            "file_size": s.file_size,
            "scan_timestamp": s.scan_timestamp.isoformat(),
            "overall_status": s.overall_status,
            "integrity_status": s.integrity_status,
            "risk_score": s.risk_score
        }
        for s in recent_records
    ]

    return DashboardStats(
        total_scanned=total_scanned,
        safe_files=safe_files,
        suspicious_files=suspicious_files,
        threats_detected=threats_detected,
        activity_7days=activity_days,
        distribution=distribution,
        recent_scans=recent_list
    )
