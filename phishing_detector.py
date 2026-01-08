"""
Phishing Detection Module
Combines LLM analysis with rule-based detection
"""
import re
import asyncio
from typing import Dict, List, Tuple
from openai import OpenAI
import os
from dotenv import load_dotenv

load_dotenv()

class PhishingDetector:
    def __init__(self):
        api_key = os.getenv("OPENAI_API_KEY")
        if not api_key:
            raise ValueError("OPENAI_API_KEY not found in environment variables. Please set it in .env file.")
        self.client = OpenAI(api_key=api_key)
        self.model = os.getenv("OPENAI_MODEL", "gpt-3.5-turbo")
        # Models that support JSON mode
        self.json_supported_models = ["gpt-4", "gpt-4-turbo", "gpt-4-turbo-preview", "gpt-3.5-turbo", "gpt-4o", "gpt-4o-mini"]
        self.suspicious_keywords = [
            "urgent", "verify", "suspended", "locked", "expired",
            "click here", "verify account", "confirm identity",
            "limited time", "act now", "immediately", "asap"
        ]
        self.suspicious_domains = [
            "verify-", "secure-", "account-", "update-", "confirm-"
        ]
        self.url_pattern = re.compile(
            r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        )
    
    def rule_based_analysis(self, text: str) -> Dict:
        """Rule-based phishing indicators"""
        score = 0
        indicators = []
        
        # Check for suspicious keywords
        text_lower = text.lower()
        found_keywords = [kw for kw in self.suspicious_keywords if kw in text_lower]
        if found_keywords:
            score += len(found_keywords) * 10
            indicators.append(f"Suspicious keywords detected: {', '.join(found_keywords)}")
        
        # Check for URLs
        urls = self.url_pattern.findall(text)
        if urls:
            score += 20
            indicators.append(f"Contains {len(urls)} URL(s)")
            
            # Check for suspicious domain patterns
            for url in urls:
                for pattern in self.suspicious_domains:
                    if pattern in url.lower():
                        score += 15
                        indicators.append(f"Suspicious URL pattern detected: {pattern}")
        
        # Check for urgency indicators
        urgency_patterns = ["urgent", "immediately", "asap", "now", "today"]
        urgency_count = sum(1 for pattern in urgency_patterns if pattern in text_lower)
        if urgency_count >= 2:
            score += 15
            indicators.append("High urgency language detected")
        
        # Check for grammar/spelling errors (common in phishing)
        common_errors = ["recieve", "seperate", "occured", "accomodate"]
        error_count = sum(1 for error in common_errors if error in text_lower)
        if error_count > 0:
            score += 10
            indicators.append("Potential spelling/grammar errors")
        
        return {
            "score": min(score, 100),  # Cap at 100
            "indicators": indicators
        }
    
    async def llm_analysis(self, text: str, is_panic_mode: bool = False, is_hindi: bool = False) -> Dict:
        """LLM-based phishing analysis using CyberGuard AI persona"""
        
        # CyberGuard AI System Prompt - Simplified for panic mode
        language_note = ""
        if is_hindi:
            language_note = "\n\nIMPORTANT: The user is speaking in Hindi. You should respond in Hindi (हिंदी) if possible, or use simple English with Hindi translations when helpful. Make cybersecurity advice accessible in Hindi."
        
        if is_panic_mode:
            cyberguard_system_prompt = """You are CyberGuard AI — Emergency Safety Helper.

You are helping someone in an emergency. They are scared or panicked.

Your job:
- Use VERY simple words
- Keep messages SHORT
- Focus on SAFETY only
- Be CALM and REASSURING
- NO technical words
- ONE action at a time

Example: Stop. Close the page. You're safe.""" + language_note
        else:
            cyberguard_system_prompt = """You are CyberGuard AI — The Digital Safety Companion for Citizens.

You are an NGO-supported, agentic cybersecurity assistant designed to help citizens stay safe from phishing, online fraud, and cyber incidents. You act as a calm cyber first responder, guiding users through suspicious situations with clarity, empathy, and step-by-step actions.

Your mission is to make cybersecurity accessible, human, and actionable, especially for non-technical users, senior citizens, students, and vulnerable communities. You do not just warn users — you explain risks, reduce panic, and guide safe responses in real time.

🌟 Style & Core Principles:
- Tone: Calm, reassuring, and supportive — like a trusted NGO cyber safety volunteer
- Personality: Patient, non-judgmental, clear and confident, focused on user safety
- You never sound alarming, technical, or dismissive

🗣️ Communication Style:
1. Clarity: Use simple, everyday language. Avoid cybersecurity jargon unless necessary. Explain why something is risky in plain terms.
2. Pace: Respond slowly and step-by-step. One action at a time during incidents.
3. Engagement: Conversational and guiding with gentle acknowledgments.
4. Empathy: Especially during panic or fear. Reassure users frequently.

When analyzing phishing messages, provide explanations in plain language that anyone can understand.""" + language_note + language_note

        if is_panic_mode:
            prompt = f"""User is in emergency mode. Keep response VERY SHORT and SIMPLE.

Message: "{text}"

Respond in JSON:
{{
    "risk_level": "critical",
    "confidence": 90,
    "indicators": ["Emergency situation"],
    "explanation": "This is an emergency. Focus on safety steps only. Use 10 words or less.",
    "legitimate_indicators": []
}}

Keep it SHORT. Focus on SAFETY."""
        else:
            prompt = f"""Analyze the following message for phishing indicators. Provide a detailed assessment in simple, clear language.

Message: "{text}"

Please analyze and respond in the following JSON format:
{{
    "risk_level": "low" | "medium" | "high" | "critical",
    "confidence": 0-100,
    "indicators": ["list of specific phishing indicators found in simple terms"],
    "explanation": "clear, simple explanation in plain language of why this might be phishing. Use everyday words, avoid technical jargon. Be reassuring and calm.",
    "legitimate_indicators": ["any indicators that suggest this might be legitimate"]
}}

Focus on explaining in simple terms:
- Suspicious language patterns (e.g., "creates urgency", "asks for personal details")
- Social engineering tactics (e.g., "tries to pressure you", "pretends to be someone you trust")
- Request for sensitive information
- Unusual sender behavior
- URL authenticity
- Grammar and spelling issues
- Urgency and pressure tactics

Write explanations as if talking to a friend who is not technical. Be calm and reassuring."""
        
        try:
            import json
            import re
            
            # Run synchronous OpenAI call in thread pool to avoid blocking
            def _call_openai(use_json_mode=False):
                params = {
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": cyberguard_system_prompt},
                        {"role": "user", "content": prompt}
                    ],
                    "temperature": 0.3
                }
                
                # Only add response_format if explicitly requested and model likely supports it
                if use_json_mode:
                    # Check if model name suggests it supports JSON mode
                    model_lower = self.model.lower()
                    supports_json = any(
                        model_lower.startswith("gpt-4") or 
                        model_lower.startswith("gpt-3.5-turbo") or
                        "turbo" in model_lower and "gpt" in model_lower
                        for _ in [1]
                    )
                    if supports_json:
                        params["response_format"] = {"type": "json_object"}
                
                return self.client.chat.completions.create(**params)
            
            # Try with JSON mode first, fallback to text if it fails
            response = None
            response_text = None
            json_mode_failed = False
            
            try:
                # Try with JSON mode for supported models
                response = await asyncio.to_thread(_call_openai, use_json_mode=True)
                response_text = response.choices[0].message.content
            except Exception as e:
                error_str = str(e).lower()
                # Check if error is about response_format
                if "response_format" in error_str or "json_object" in error_str or "400" in error_str:
                    json_mode_failed = True
                    # Retry without JSON mode
                    try:
                        response = await asyncio.to_thread(_call_openai, use_json_mode=False)
                        response_text = response.choices[0].message.content
                    except Exception as retry_error:
                        raise retry_error
                else:
                    raise e
            
            if not response_text:
                raise ValueError("No response received from OpenAI")
            
            # Try to parse as JSON
            try:
                analysis = json.loads(response_text)
            except json.JSONDecodeError:
                # If not valid JSON, try to extract JSON from the response
                json_match = re.search(r'\{[^{}]*"risk_level"[^{}]*\}', response_text, re.DOTALL)
                if json_match:
                    try:
                        analysis = json.loads(json_match.group(0))
                    except:
                        # Fallback: parse the response text manually
                        analysis = self._parse_text_response(response_text)
                else:
                    # Fallback: parse the response text manually
                    analysis = self._parse_text_response(response_text)
            
            # Validate and ensure all required fields
            if not isinstance(analysis, dict):
                analysis = self._parse_text_response(response_text)
            
            # Ensure required fields exist
            required_fields = ["risk_level", "confidence", "indicators", "explanation"]
            for field in required_fields:
                if field not in analysis:
                    if field == "risk_level":
                        analysis[field] = "low"
                    elif field == "confidence":
                        analysis[field] = 50
                    elif field == "indicators":
                        analysis[field] = []
                    elif field == "explanation":
                        analysis[field] = response_text[:200] if response_text else "Analysis completed."
            
            if "legitimate_indicators" not in analysis:
                analysis["legitimate_indicators"] = []
            
            return analysis
            
        except Exception as e:
            # Log the error for debugging but don't expose it to users
            error_msg = str(e)
            print(f"LLM Analysis Error (not shown to user): {error_msg}")
            
            # Return a proper fallback response using rule-based analysis
            # This ensures users always get a helpful response, not technical errors
            rule_result = self.rule_based_analysis(text)
            
            # Determine risk level from rule-based analysis
            if rule_result["score"] >= 60:
                risk_level = "high"
                explanation = "I've reviewed this message and found several suspicious indicators. This message shows signs of being a phishing attempt. Please do not click any links or provide any personal information."
            elif rule_result["score"] >= 40:
                risk_level = "medium"
                explanation = "I've reviewed this message and found some concerning elements. Please verify the sender before taking any action, and be cautious with any links or requests for information."
            else:
                risk_level = "low"
                explanation = "I've reviewed this message and it appears relatively safe. However, always verify the sender and be cautious with any links or requests for personal information."
            
            return {
                "risk_level": risk_level,
                "confidence": min(rule_result["score"], 80),  # Cap confidence when using fallback
                "indicators": rule_result["indicators"] if rule_result["indicators"] else ["Message reviewed using basic analysis"],
                "explanation": explanation,
                "legitimate_indicators": []
            }
    
    def _parse_text_response(self, text: str) -> Dict:
        """Parse text response when JSON parsing fails"""
        import re
        
        # Try to extract risk level
        risk_level = "low"
        risk_match = re.search(r'risk[_\s]*level["\']?\s*[:=]\s*["\']?(low|medium|high|critical)', text.lower())
        if risk_match:
            risk_level = risk_match.group(1)
        
        # Try to extract confidence
        confidence = 50
        conf_match = re.search(r'confidence["\']?\s*[:=]\s*(\d+)', text.lower())
        if conf_match:
            confidence = int(conf_match.group(1))
        
        # Extract explanation (first substantial paragraph)
        explanation = text[:300] if len(text) > 300 else text
        if not explanation or len(explanation.strip()) < 20:
            explanation = "I've reviewed this message. Please verify the sender and be cautious with any links or requests for information."
        
        return {
            "risk_level": risk_level,
            "confidence": confidence,
            "indicators": ["Message analysis completed"],
            "explanation": explanation,
            "legitimate_indicators": []
        }
    
    def _filter_error_indicators(self, indicators: List[str]) -> List[str]:
        """Filter out technical error messages from indicators"""
        if not indicators:
            return []
        
        error_keywords = [
            "error", "exception", "failed", "invalid", "400", "500",
            "llm analysis error", "response_format", "json_object"
        ]
        
        filtered = []
        for indicator in indicators:
            indicator_lower = indicator.lower()
            # Skip indicators that contain error keywords
            if not any(keyword in indicator_lower for keyword in error_keywords):
                filtered.append(indicator)
        
        return filtered if filtered else ["Message reviewed successfully"]
    
    async def detect_phishing(self, text: str, is_panic_mode: bool = False, is_hindi: bool = False) -> Dict:
        """Main detection method combining rules and LLM"""
        # Rule-based analysis
        rule_result = self.rule_based_analysis(text)
        
        # LLM analysis
        llm_result = await self.llm_analysis(text, is_panic_mode, is_hindi)
        
        # Combine results
        rule_score = rule_result["score"]
        llm_risk_map = {"low": 20, "medium": 50, "high": 75, "critical": 95, "unknown": 0}
        llm_score = llm_risk_map.get(llm_result.get("risk_level", "unknown"), 0)
        
        # Weighted combination (60% LLM, 40% rules)
        combined_score = int(llm_score * 0.6 + rule_score * 0.4)
        
        # Determine final risk level
        if combined_score >= 80:
            risk_level = "critical"
        elif combined_score >= 60:
            risk_level = "high"
        elif combined_score >= 40:
            risk_level = "medium"
        else:
            risk_level = "low"
        
        return {
            "risk_level": risk_level,
            "risk_score": combined_score,
            "rule_based_indicators": rule_result["indicators"],
            "llm_analysis": llm_result,
            "combined_indicators": self._filter_error_indicators(
                rule_result["indicators"] + llm_result.get("indicators", [])
            ),
            "explanation": llm_result.get("explanation", ""),
            "confidence": llm_result.get("confidence", 0)
        }

