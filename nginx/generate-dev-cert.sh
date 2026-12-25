#!/bin/sh
# Certificat auto-signe pour le DEV local uniquement.
set -e
mkdir -p "$(dirname "$0")/certs"
cd "$(dirname "$0")/certs"
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout privkey.pem -out fullchain.pem \
  -subj "/C=TN/ST=Tunis/L=Tunis/O=CyberGIS Telecom/CN=localhost"
echo "Certificat de dev genere dans nginx/certs/"
