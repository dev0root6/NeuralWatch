# NeuralWatch dashboard: static build served by nginx, which also proxies
# /api to the agent (the job Vite's dev proxy does in development).
FROM node:20-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY --from=build /src/dist /usr/share/nginx/html
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
ENV NEURALWATCH_API=http://agent:8000
EXPOSE 80
