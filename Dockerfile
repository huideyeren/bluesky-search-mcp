FROM node:26-bookworm-slim
WORKDIR /app
RUN mkdir /data && chown node:node /data /app
USER node
COPY --chown=node:node package*.json ./
RUN npm ci --omit=dev --ignore-scripts --registry=https://registry.npmjs.org/
COPY --chown=node:node src ./src
ENV HOST=0.0.0.0 PORT=3000 DB_PATH=/data/auth.sqlite
EXPOSE 3000
CMD ["node","src/index.ts"]
