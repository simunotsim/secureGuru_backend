"""
Session State Manager for Agentic Incident Response
Tracks user sessions and incident response progress
"""
from typing import Dict, Optional
from datetime import datetime
import uuid

class SessionManager:
    def __init__(self):
        # In-memory storage: session_id -> session_data
        self.sessions: Dict[str, Dict] = {}
    
    def create_session(self, session_id: Optional[str] = None) -> str:
        """Create a new session or return existing session_id"""
        if session_id and session_id in self.sessions:
            return session_id
        
        if not session_id:
            session_id = str(uuid.uuid4())
        
        self.sessions[session_id] = {
            "session_id": session_id,
            "created_at": datetime.now().isoformat(),
            "incident_active": False,
            "incident_type": None,
            "current_step": 0,
            "total_steps": 0,
            "playbook": None,
            "incident_status": None,  # "active", "completed", "cancelled"
            "completed_steps": [],
            "panic_mode": False,  # Emergency button / panic mode flag
            "last_updated": datetime.now().isoformat()
        }
        return session_id
    
    def get_session(self, session_id: str) -> Optional[Dict]:
        """Get session data"""
        return self.sessions.get(session_id)
    
    def start_incident(self, session_id: str, incident_type: str, playbook: Dict, panic_mode: bool = False) -> bool:
        """Start an incident response flow"""
        if session_id not in self.sessions:
            return False
        
        self.sessions[session_id].update({
            "incident_active": True,
            "incident_type": incident_type,
            "current_step": 1,
            "total_steps": len(playbook.get("steps", [])),
            "playbook": playbook,
            "incident_status": "active",
            "completed_steps": [],
            "panic_mode": panic_mode,
            "last_updated": datetime.now().isoformat()
        })
        return True
    
    def set_panic_mode(self, session_id: str, panic_mode: bool) -> bool:
        """Set panic mode for a session"""
        session = self.get_session(session_id)
        if not session:
            return False
        session["panic_mode"] = panic_mode
        session["last_updated"] = datetime.now().isoformat()
        return True
    
    def is_panic_mode(self, session_id: str) -> bool:
        """Check if session is in panic mode"""
        session = self.get_session(session_id)
        return session.get("panic_mode", False) if session else False
    
    def get_current_step(self, session_id: str) -> Optional[Dict]:
        """Get the current step for the session"""
        session = self.get_session(session_id)
        if not session or not session.get("incident_active"):
            return None
        
        playbook = session.get("playbook")
        current_step_num = session.get("current_step", 1)
        
        if not playbook or not playbook.get("steps"):
            return None
        
        steps = playbook["steps"]
        if current_step_num > len(steps):
            return None
        
        step = steps[current_step_num - 1]
        return {
            "step_number": current_step_num,
            "total_steps": session.get("total_steps", 0),
            "action": step.get("action", ""),
            "details": step.get("details", ""),
            "reason": step.get("reason", ""),
            "is_last": current_step_num == len(steps)
        }
    
    def complete_step(self, session_id: str) -> Optional[Dict]:
        """Mark current step as complete and move to next"""
        session = self.get_session(session_id)
        if not session or not session.get("incident_active"):
            return None
        
        current_step = session.get("current_step", 1)
        total_steps = session.get("total_steps", 0)
        
        # Mark current step as completed
        completed = session.get("completed_steps", [])
        if current_step not in completed:
            completed.append(current_step)
        
        # Move to next step
        if current_step < total_steps:
            session["current_step"] = current_step + 1
            session["last_updated"] = datetime.now().isoformat()
            return self.get_current_step(session_id)
        else:
            # All steps completed
            session["incident_active"] = False
            session["incident_status"] = "completed"
            session["last_updated"] = datetime.now().isoformat()
            return {
                "step_number": total_steps,
                "total_steps": total_steps,
                "action": "All steps completed",
                "details": "Great job! You've completed all the incident response steps.",
                "reason": "Incident response flow completed successfully.",
                "is_last": True,
                "completed": True
            }
    
    def cancel_incident(self, session_id: str) -> bool:
        """Cancel an active incident"""
        session = self.get_session(session_id)
        if not session:
            return False
        
        session["incident_active"] = False
        session["incident_status"] = "cancelled"
        session["last_updated"] = datetime.now().isoformat()
        return True
    
    def get_incident_status(self, session_id: str) -> Optional[Dict]:
        """Get current incident status"""
        session = self.get_session(session_id)
        if not session:
            return None
        
        return {
            "incident_active": session.get("incident_active", False),
            "incident_type": session.get("incident_type"),
            "incident_status": session.get("incident_status"),
            "current_step": session.get("current_step", 0),
            "total_steps": session.get("total_steps", 0),
            "completed_steps": session.get("completed_steps", [])
        }

# Global session manager instance
session_manager = SessionManager()
