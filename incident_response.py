"""
Incident Response Playbooks
Provides step-by-step guidance based on risk level and incident type
"""
from typing import Dict, List, Optional
import json
import os

class IncidentResponse:
    def __init__(self):
        # Load agentic playbooks from JSON
        self.agentic_playbooks = self._load_agentic_playbooks()
        
        # Legacy playbooks for risk-based responses
        self.playbooks = {
            "critical": {
                "title": "Critical Risk - Immediate Action Required",
                "steps": [
                    {
                        "step": 1,
                        "action": "DO NOT click any links or download attachments",
                        "details": "If you haven't clicked anything yet, stop immediately. Do not interact with the message further."
                    },
                    {
                        "step": 2,
                        "action": "Report to IT Security immediately",
                        "details": "Contact your IT security team or helpdesk right away. Forward the suspicious message to them."
                    },
                    {
                        "step": 3,
                        "action": "Change passwords if you clicked anything",
                        "details": "If you clicked a link or entered credentials, change all passwords immediately, especially for the affected account."
                    },
                    {
                        "step": 4,
                        "action": "Enable multi-factor authentication",
                        "details": "Enable MFA on all critical accounts if not already enabled."
                    },
                    {
                        "step": 5,
                        "action": "Monitor accounts for suspicious activity",
                        "details": "Check your bank statements, email activity, and other accounts for any unauthorized access."
                    },
                    {
                        "step": 6,
                        "action": "Scan your device for malware",
                        "details": "Run a full antivirus scan on your device to check for any malware that may have been installed."
                    }
                ],
                "priority": "IMMEDIATE"
            },
            "high": {
                "title": "High Risk - Take Precautions",
                "steps": [
                    {
                        "step": 1,
                        "action": "Do not interact with the message",
                        "details": "Do not click links, download attachments, or reply to the message."
                    },
                    {
                        "step": 2,
                        "action": "Verify the sender through alternative means",
                        "details": "If the message claims to be from a known contact, verify through a different channel (phone call, separate email)."
                    },
                    {
                        "step": 3,
                        "action": "Report to IT Security",
                        "details": "Forward the suspicious message to your IT security team for analysis."
                    },
                    {
                        "step": 4,
                        "action": "Delete the message",
                        "details": "After reporting, delete the message from your inbox."
                    },
                    {
                        "step": 5,
                        "action": "Review security best practices",
                        "details": "Take this as an opportunity to review phishing awareness training materials."
                    }
                ],
                "priority": "HIGH"
            },
            "medium": {
                "title": "Medium Risk - Exercise Caution",
                "steps": [
                    {
                        "step": 1,
                        "action": "Verify the source",
                        "details": "Check if the sender is legitimate and if you were expecting this message."
                    },
                    {
                        "step": 2,
                        "action": "Examine URLs carefully",
                        "details": "Hover over links (without clicking) to see the actual destination URL. Look for misspellings or suspicious domains."
                    },
                    {
                        "step": 3,
                        "action": "Check for red flags",
                        "details": "Look for urgency, poor grammar, requests for sensitive information, or unusual requests."
                    },
                    {
                        "step": 4,
                        "action": "When in doubt, don't click",
                        "details": "If you're unsure, contact the sender through a verified channel to confirm."
                    },
                    {
                        "step": 5,
                        "action": "Report if confirmed suspicious",
                        "details": "If you determine it's phishing, report it to IT security."
                    }
                ],
                "priority": "MEDIUM"
            },
            "low": {
                "title": "Low Risk - Likely Safe",
                "steps": [
                    {
                        "step": 1,
                        "action": "Review the message content",
                        "details": "The message appears to be low risk, but always verify the sender is legitimate."
                    },
                    {
                        "step": 2,
                        "action": "Check sender details",
                        "details": "Verify the sender's email address matches known contacts or legitimate organizations."
                    },
                    {
                        "step": 3,
                        "action": "Proceed with caution",
                        "details": "You can proceed, but remain vigilant. If anything seems off, don't hesitate to verify."
                    }
                ],
                "priority": "LOW"
            }
        }
    
    def get_response_playbook(self, risk_level: str) -> Dict:
        """Get incident response playbook for a given risk level"""
        return self.playbooks.get(risk_level.lower(), self.playbooks["medium"])
    
    def get_custom_guidance(self, risk_level: str, indicators: List[str]) -> Dict:
        """Get customized guidance based on specific indicators"""
        playbook = self.get_response_playbook(risk_level)
        
        # Add indicator-specific guidance
        custom_steps = []
        if any("url" in ind.lower() for ind in indicators):
            custom_steps.append({
                "step": len(playbook["steps"]) + 1,
                "action": "URL Analysis",
                "details": "The message contains suspicious URLs. Never click on links from untrusted sources. Always verify URLs by typing them manually or using bookmarks."
            })
        
        if any("urgent" in ind.lower() or "urgency" in ind.lower() for ind in indicators):
            custom_steps.append({
                "step": len(playbook["steps"]) + len(custom_steps) + 1,
                "action": "Urgency Warning",
                "details": "Phishing attacks often use urgency to pressure victims. Legitimate organizations rarely require immediate action. Take time to verify."
            })
        
        return {
            **playbook,
            "custom_steps": custom_steps,
            "total_steps": len(playbook["steps"]) + len(custom_steps)
        }
    
    def _load_agentic_playbooks(self) -> Dict:
        """Load agentic playbooks from JSON file"""
        try:
            playbook_path = os.path.join(os.path.dirname(__file__), "playbooks.json")
            with open(playbook_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except FileNotFoundError:
            print("Warning: playbooks.json not found. Using empty playbooks.")
            return {}
        except json.JSONDecodeError as e:
            print(f"Error loading playbooks.json: {e}")
            return {}
    
    def get_incident_playbook(self, incident_type: str) -> Optional[Dict]:
        """
        Get playbook for a specific incident type (agentic flow)
        
        Args:
            incident_type: "phishing_click", "credential_leak", or "malware"
        
        Returns:
            Playbook dict with steps, or None if not found
        """
        return self.agentic_playbooks.get(incident_type)





