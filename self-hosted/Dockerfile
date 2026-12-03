# Build from SDK-security-monitor: docker build -f self-hosted/Dockerfile .
FROM node:24-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm install --ignore-scripts
COPY tsconfig.json ./
COPY scripts ./scripts
COPY src ./src
RUN npm run build
FROM node:24-alpine
WORKDIR /app/self-hosted
COPY self-hosted/package*.json ./
RUN npm install --omit=dev --ignore-scripts
COPY --from=build /app/dist /app/dist
COPY self-hosted/*.mjs ./
ENV PROXIMUS_BIND=0.0.0.0
ENV PROXIMUS_GATEWAY_CONFIG=/data/gateway.config.json
ENV PROXIMUS_SQLITE_PATH=/data/proximus.sqlite
USER node
EXPOSE 8787
CMD ["node", "server.mjs"]
