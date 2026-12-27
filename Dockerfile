FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS runtime-files
# Patch upstream Alpine busybox CVE and remove bundled package managers.
RUN apk upgrade --no-cache busybox busybox-binsh ssl_client \
    && rm -rf /usr/local/lib/node_modules /opt/yarn* \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
    /usr/local/bin/yarn /usr/local/bin/yarnpkg

# Copy the cleaned filesystem so removed packages are absent from final layers.
FROM scratch
COPY --from=runtime-files / /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WORKDIR /app
COPY --chown=node:node package.json server.js healthcheck.js ./
USER node
EXPOSE 3000
HEALTHCHECK --interval=3s --timeout=3s --start-period=3s --retries=3 CMD ["node", "healthcheck.js"]
CMD ["node", "server.js"]
