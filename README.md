# Backend - Phishing Detection API

FastAPI backend for phishing detection and incident response.

## Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Set up environment variables:
```bash
cp .env.example .env
# Edit .env and add your OPENAI_API_KEY
```

3. Run the server:
```bash
python main.py
```

## API Documentation

Once running, visit:
- API Docs: `http://localhost:8000/docs`
- Alternative Docs: `http://localhost:8000/redoc`

## Modules

- `main.py`: FastAPI application and routes
- `phishing_detector.py`: Phishing detection (LLM + rules)
- `intent_detector.py`: User intent detection
- `incident_response.py`: Incident response playbooks





