FROM quay.io/keycloak/keycloak:26.8.2

COPY keycloak/iam-realm.json /opt/keycloak/data/import/iam-realm.json

ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]

CMD ["start", "--import-realm"]
