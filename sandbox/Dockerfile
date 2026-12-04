# The deliberately vulnerable demo target. Insecure on purpose: publish its
# port on 127.0.0.1 only (compose.yaml does).
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:22-alpine
WORKDIR /app
# Listen on the container's interface so the published port reaches it.
ENV NODE_ENV=production HOST=0.0.0.0 PORT=4000
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json openapi.yaml roles.yaml ./
USER node
EXPOSE 4000
CMD ["node", "dist/index.js"]
