FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY package*.json ./
RUN npm install --omit=dev
COPY src ./src
COPY public ./public
COPY tests ./tests
RUN mkdir -p /app/data /app/private-uploads && chown -R node:node /app/data /app/private-uploads
USER node
EXPOSE 3000
CMD ["node", "src/server.js"]
