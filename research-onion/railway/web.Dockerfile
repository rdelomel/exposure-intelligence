FROM nginx:1.27-alpine

COPY research-onion/site/ /usr/share/nginx/html/
COPY research-onion/nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 8080
