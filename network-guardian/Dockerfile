
FROM python:3.10-slim

# ping, arp 명령어 사용을 위해 관련 도구 설치
RUN apt-get update && apt-get install -y iputils-ping net-tools

WORKDIR /app

COPY guardian.py .

CMD ["python", "-u", "guardian.py"]
