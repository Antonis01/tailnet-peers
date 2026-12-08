FROM python:3.13-alpine

# conntrack reads the kernel connection table (live mode / ports). It is the only
# program given CAP_NET_ADMIN, as a file capability, so tsmon itself runs as a
# normal user with no capabilities. libcap-utils is only needed for setcap.
RUN apk add --no-cache conntrack-tools \
 && apk add --no-cache --virtual .setcap libcap-utils \
 && setcap cap_net_admin+ep "$(command -v conntrack)" \
 && apk del .setcap \
 && adduser -D -H -u 1000 tsmon \
 && mkdir /data && chown tsmon:tsmon /data && chmod 700 /data

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

WORKDIR /app
# owned by root and read-only to tsmon, so a compromised process can't change its own code
COPY app.py auth.py auth.css index.html login.html setup.html account.html ./
COPY static ./static

USER tsmon
VOLUME /data
EXPOSE 8095
CMD ["python", "app.py"]
