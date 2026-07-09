# ---- build stage ----
FROM node:20-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

# ---- runtime stage (Nginx serves SPA + TLS + /api proxy) ----
FROM nginx:1.27-alpine
RUN apk add --no-cache openssl

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html

# Generate a self-signed cert at build time (10y validity, CN=localhost).
RUN mkdir -p /etc/nginx/certs && \
    openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
      -keyout /etc/nginx/certs/wiri.key \
      -out /etc/nginx/certs/wiri.crt \
      -subj "/C=US/ST=NA/L=NA/O=WIRI/CN=localhost"

EXPOSE 80 443
