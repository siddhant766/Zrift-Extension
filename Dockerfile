FROM node:20-bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends python3 python3-pip && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install otplib SMS service dependencies
COPY otp-sms-service/package*.json ./otp-sms-service/
RUN cd otp-sms-service && npm install --omit=dev

# Install FastAPI ML backend dependencies
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip3 install --no-cache-dir --break-system-packages -r backend/requirements.txt

# Copy runtime source directories
COPY otp-sms-service ./otp-sms-service
COPY backend ./backend
COPY adaptive-auth-extension ./adaptive-auth-extension
COPY start.sh ./start.sh
RUN chmod +x ./start.sh

ENV PORT=7860
ENV OTP_SERVICE_URL=http://127.0.0.1:4000
ENV ALLOWED_ORIGINS=*

EXPOSE 7860

CMD ["sh", "./start.sh"]
