FROM python:3.12-slim
COPY apps/shop/app.py /srv/app.py
COPY seed.json /srv/seed.json
USER 1000:1000
EXPOSE 8000
CMD ["python", "/srv/app.py"]
