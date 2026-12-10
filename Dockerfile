FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY vulntriage ./vulntriage
COPY scripts ./scripts
COPY data/intel ./data/intel
COPY data/cve_sample.json ./data/
COPY app.py ./
RUN python scripts/build.py && useradd --create-home vt && chown -R vt /app
USER vt
EXPOSE 8000 8501
# API by default; for the dashboard: docker run -p 8501:8501 vulntriage streamlit run app.py
CMD ["uvicorn", "vulntriage.api:app", "--host", "0.0.0.0", "--port", "8000"]
