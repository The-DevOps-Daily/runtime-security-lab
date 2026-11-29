FROM alpine:3.22 AS build
RUN apk add --no-cache build-base
COPY fake-miner.c /src/
RUN gcc -O1 -static -o /xmrig /src/fake-miner.c

FROM python:3.13-alpine
RUN apk add --no-cache bash curl
COPY --from=build /xmrig /opt/payload/xmrig
COPY app.py /app/app.py
USER root
EXPOSE 8080
CMD ["python3", "-u", "/app/app.py"]
