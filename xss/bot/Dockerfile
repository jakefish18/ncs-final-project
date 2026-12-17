FROM node:23

RUN apt-get update && apt-get install --no-install-recommends -y \
    chromium \
    chromium-sandbox

COPY src/package.json src/package-lock.json ./
RUN npm install

ENV PUPPETEER_SKIP_CHROMIUM_DOWNLOAD=true
ENV PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium

COPY ./src ./app/src

WORKDIR /app/src

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
  CMD curl --fail http://localhost:5000/ || exit 1

CMD ["node", "main.js"]
