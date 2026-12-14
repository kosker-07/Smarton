FROM nginx:alpine
COPY index.html /usr/share/nginx/html/index.html
COPY presentation.html /usr/share/nginx/html/presentation.html
EXPOSE 80
