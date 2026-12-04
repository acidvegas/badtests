FROM python:3-alpine
WORKDIR /app
COPY badtests.py .
EXPOSE 60666
CMD ["python", "badtests.py"]
