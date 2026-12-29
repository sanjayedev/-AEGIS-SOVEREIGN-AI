# Stage 1: Build the React + TypeScript frontend
FROM node:22-alpine AS frontend
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY index.html vite.config.ts tsconfig.json tsconfig.app.json tsconfig.node.json ./
COPY sample_docs ./sample_docs
COPY src ./src
RUN npm run build

# Stage 2: Minimal Python FastAPI runtime
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt cryptography

COPY backend ./backend
COPY run_demo.py ./
COPY sample_docs ./sample_docs
COPY --from=frontend /app/dist ./dist

RUN mkdir -p /app/runtime_data/uploads
VOLUME ["/app/runtime_data"]

EXPOSE 8000
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
