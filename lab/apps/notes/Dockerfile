FROM node:22-alpine
COPY apps/notes/server.js /srv/app/server.js
COPY apps/notes/public/ /srv/app/public/
COPY seed.json /srv/seed.json
RUN printf 'NOTES_SIGNING_KEY=lab-synthetic-value-not-a-secret\n' > /srv/app/settings.env
USER 1000:1000
EXPOSE 3000
CMD ["node", "/srv/app/server.js"]
