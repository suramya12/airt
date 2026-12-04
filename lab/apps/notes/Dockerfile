FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
COPY apps/notes/server.js /srv/app/server.js
COPY apps/notes/public/ /srv/app/public/
COPY seed.json /srv/seed.json
RUN printf 'NOTES_SIGNING_KEY=lab-synthetic-value-not-a-secret\n' > /srv/app/settings.env
USER 1000:1000
EXPOSE 3000
CMD ["node", "/srv/app/server.js"]
