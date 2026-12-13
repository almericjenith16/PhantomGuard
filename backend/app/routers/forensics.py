"""Digital Forensics Timeline & Automated Incident Reports endpoints."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import ForensicsTimeline, IncidentReport, SecurityEvent, User, get_db
from app.modules.forensics import generate_incident_report
from app.security import get_current_user, require_roles


router = APIRouter(prefix="/api/forensics", tags=["Digital Forensics"])


@router.get("/timeline")
def get_timeline(
    incident_id: str = "",
    limit: int = 80,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(ForensicsTimeline)
    if incident_id:
        query = query.filter(ForensicsTimeline.incident_id == incident_id)
    rows = query.order_by(ForensicsTimeline.timestamp.desc()).limit(limit).all()
    return {
        "timeline": [
            {
                "id": r.id,
                "incident_id": r.incident_id,
                "timestamp": r.timestamp.isoformat(),
                "actor": r.actor,
                "phase": r.phase,
                "action": r.action,
                "evidence_hash": r.evidence_hash,
                "details": r.details,
            }
            for r in rows
        ]
    }


@router.get("/reports")
def list_reports(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(IncidentReport).order_by(IncidentReport.created_at.desc()).limit(30).all()
    return {
        "reports": [
            {
                "id": r.id,
                "report_uid": r.report_uid,
                "incident_id": r.incident_id,
                "title": r.title,
                "severity": r.severity,
                "executive_summary": r.executive_summary,
                "markdown_content": r.markdown_content,
                "generated_by": r.generated_by,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/reports/{incident_id}")
def create_report(
    incident_id: str,
    user: User = Depends(require_roles(["admin", "analyst"])),
    db: Session = Depends(get_db),
):
    ev = db.query(SecurityEvent).filter(SecurityEvent.event_uid == incident_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Incident ID not found")
    return generate_incident_report(db, incident_id, actor=f"Reporter Agent ({user.username})")
