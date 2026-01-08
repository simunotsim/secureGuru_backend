"""
Incident Type Classifier
Classifies the type of security incident based on user input
"""
import re
from typing import Dict, Optional

class IncidentClassifier:
    def __init__(self):
        # Keywords for different incident types
        self.incident_patterns = {
            "phishing_click": {
                "keywords": ["clicked", "click", "opened link", "opened the link", "visited", "went to"],
                "patterns": [
                    r"i.*clicked",
                    r"clicked.*link",
                    r"opened.*link",
                    r"visited.*url"
                ]
            },
            "credential_leak": {
                "keywords": ["password", "login", "credentials", "username", "entered", "typed", "shared"],
                "patterns": [
                    r"entered.*password",
                    r"shared.*password",
                    r"gave.*password",
                    r"typed.*login",
                    r"entered.*credentials"
                ]
            },
            "malware": {
                "keywords": ["downloaded", "installed", "file", "attachment", "virus", "malware", "infected"],
                "patterns": [
                    r"downloaded.*file",
                    r"installed.*something",
                    r"opened.*attachment",
                    r"virus",
                    r"malware",
                    r"infected"
                ]
            }
        }
    
    def classify_incident(self, user_message: str, context: Optional[Dict] = None) -> Dict:
        """
        Classify the type of incident based on user message
        
        Returns:
            {
                "incident_type": "phishing_click" | "credential_leak" | "malware" | "unknown",
                "confidence": 0-100,
                "indicators": [list of matched indicators]
            }
        """
        user_message_lower = user_message.lower()
        scores = {}
        all_indicators = []
        
        for incident_type, data in self.incident_patterns.items():
            score = 0
            indicators = []
            
            # Check keywords
            for keyword in data["keywords"]:
                if keyword in user_message_lower:
                    score += 10
                    indicators.append(f"Keyword: '{keyword}'")
            
            # Check patterns
            for pattern in data["patterns"]:
                if re.search(pattern, user_message_lower):
                    score += 15
                    indicators.append(f"Pattern match: {pattern}")
            
            if score > 0:
                scores[incident_type] = score
                all_indicators.extend(indicators)
        
        # Determine incident type
        if not scores:
            return {
                "incident_type": "phishing_click",  # Default to most common
                "confidence": 50,
                "indicators": ["No specific indicators found, defaulting to phishing click"]
            }
        
        # Get highest scoring incident type
        best_type = max(scores.items(), key=lambda x: x[1])
        max_score = best_type[1]
        total_score = sum(scores.values())
        
        confidence = min(int((max_score / total_score) * 100) if total_score > 0 else 50, 100)
        
        return {
            "incident_type": best_type[0],
            "confidence": confidence,
            "indicators": [ind for ind in all_indicators if best_type[0] in ind or "Keyword" in ind]
        }
    
    def is_incident_trigger(self, user_message: str) -> bool:
        """Check if message indicates an incident has occurred"""
        triggers = [
            "i clicked", "i opened", "i downloaded", "i entered",
            "i shared", "i gave", "clicked it", "opened it",
            "lost money", "hacked", "compromised", "infected",
            "urgent help", "emergency", "i need help"
        ]
        
        user_message_lower = user_message.lower()
        return any(trigger in user_message_lower for trigger in triggers)
