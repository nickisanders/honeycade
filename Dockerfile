# syntax=docker/dockerfile:1

# Honeycade as a drop-in reverse proxy, for any stack: `docker run honeycade <target-url> [flags]`.
# Point the published port at the world and the proxy at your app. See examples/docker-compose.yml.

# --- build: compile the TypeScript to dist/ ---
FROM node:22-alpine AS build
WORKDIR /app
# Install dev deps (just the TypeScript compiler) against the committed lockfile.
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.build.json ./
COPY src ./src
RUN npm run build

# --- runtime: ship only node + the compiled dist. Honeycade has no runtime dependencies, so
#     there is nothing to install here, which keeps the image tiny and the attack surface small. ---
FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
COPY package.json ./
COPY --from=build /app/dist ./dist
# The proxy listens on 8080 by default (override with --port or $PORT).
EXPOSE 8080
# Drop to the image's built-in unprivileged user.
USER node
ENTRYPOINT ["node", "dist/cli.js"]
# With no args, print help; `docker run <image> http://app:3000 --port 8080` overrides this.
CMD ["--help"]
