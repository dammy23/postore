ARG PHP=8.2
FROM php:${PHP}-fpm
RUN docker-php-ext-install pdo_mysql
