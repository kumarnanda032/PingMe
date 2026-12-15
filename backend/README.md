# Backend (FastAPI + MongoDB) - runs on port 8000

1. Copy `.env.example` to `.env` and set your NEW MongoDB password and `DB_NAME`.
2. Install and run:

       pip install -r requirements.txt
       python run.py

3. Check http://localhost:8000/health and http://localhost:8000/docs

Endpoint: POST /register (multipart form data)
