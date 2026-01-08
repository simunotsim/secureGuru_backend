"""
Intent Detection Module
Detects user intent from chat messages
"""
import re
from typing import Dict, List

class IntentDetector:
    def __init__(self):
        self.intents = {
            "check_phishing": {
                "patterns": [
                    r"is.*phish", r"phish", r"suspicious", r"scam", r"fraud",
                    r"check.*email", r"verify.*message", r"safe.*click",
                    r"legitimate", r"real.*fake"
                ],
                "keywords": ["check", "verify", "phishing", "suspicious", "scam", "legitimate"]
            },
            "report_incident": {
                "patterns": [
                    r"report", r"incident", r"clicked", r"opened", r"compromised",
                    r"infected", r"hacked", r"breach", r"i.*clicked", r"i.*opened",
                    r"i.*think.*hacked", r"i.*think.*infected"
                ],
                "keywords": ["report", "incident", "clicked", "opened", "compromised", "hacked", "infected", "breach", "panic", "scared", "worried"]
            },
            "panic_mode": {
                "patterns": [
                    r"i.*clicked", r"i.*opened", r"i.*think.*hacked", r"i.*think.*infected",
                    r"what.*do.*now", r"help.*urgent", r"emergency", r"panic", r"scared",
                    r"worried", r"afraid", r"oh no", r"i.*messed.*up"
                ],
                "keywords": ["clicked", "opened", "hacked", "infected", "urgent", "emergency", "panic", "scared", "worried", "afraid", "help"]
            },
            "get_help": {
                "patterns": [
                    r"help", r"what.*do", r"how.*handle", r"steps", r"guidance",
                    r"what.*next", r"should.*do"
                ],
                "keywords": ["help", "what", "how", "steps", "guidance"]
            },
            "general_question": {
                "patterns": [
                    r"what.*phish", r"explain", r"tell.*about", r"information"
                ],
                "keywords": ["what", "explain", "tell", "information"]
            }
        }
    
    def detect_intent(self, text: str) -> Dict:
        """Detect user intent from text"""
        text_lower = text.lower()
        intent_scores = {}
        
        for intent_name, intent_data in self.intents.items():
            score = 0
            
            # Check patterns
            for pattern in intent_data["patterns"]:
                if re.search(pattern, text_lower):
                    score += 10
            
            # Check keywords
            for keyword in intent_data["keywords"]:
                if keyword in text_lower:
                    score += 5
            
            if score > 0:
                intent_scores[intent_name] = score
        
        if not intent_scores:
            return {
                "intent": "unknown",
                "confidence": 0,
                "all_scores": {}
            }
        
        # Get highest scoring intent
        best_intent = max(intent_scores.items(), key=lambda x: x[1])
        total_score = sum(intent_scores.values())
        confidence = int((best_intent[1] / total_score) * 100) if total_score > 0 else 0
        
        return {
            "intent": best_intent[0],
            "confidence": confidence,
            "all_scores": intent_scores
        }





