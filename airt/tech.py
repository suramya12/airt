"""Technology fingerprint from what a page already showed: response headers, cookie names, script paths and the
meta generator. Names match the framework skills (`airt-fw-<name>`). Pure functions, no traffic."""
from __future__ import annotations

import re


def detect(headers: dict | None, cookies=(), scripts=(), generator: str | None = None) -> list[str]:
    h = {str(k).lower(): str(v or "") for k, v in (headers or {}).items()}
    ck = {str(c.get("name") if isinstance(c, dict) else c).lower() for c in cookies or ()}
    urls = " ".join(str(s.get("url") if isinstance(s, dict) else s) for s in scripts or ()).lower()
    gen = str(generator or "").lower()
    powered, server = h.get("x-powered-by", "").lower(), h.get("server", "").lower()
    out = []

    def add(name, cond):
        if cond and name not in out:
            out.append(name)

    add("springboot", "x-application-context" in h or ("jsessionid" in ck and re.search(r"tomcat|coyote|jetty", server)))
    add("nextjs", "next.js" in powered or "/_next/" in urls)
    add("django", "csrftoken" in ck or "wsgiserver" in server or "django_language" in ck)
    add("laravel", "laravel_session" in ck or ("xsrf-token" in ck and "php" in powered))
    add("aspnet", "asp.net" in powered or "x-aspnet-version" in h or "x-aspnetmvc-version" in h
        or "asp.net_sessionid" in ck or any(c.startswith(".aspnetcore") for c in ck))
    add("node-express", "express" in powered or "connect.sid" in ck)
    add("wordpress", "wordpress" in gen or "/wp-content/" in urls or "/wp-includes/" in urls
        or any(c.startswith("wordpress_") for c in ck) or "wp-json" in h.get("link", "").lower())
    add("firebase-supabase", bool(re.search(r"firebaseio\.com|firebaseapp\.com|identitytoolkit|supabase\.co|/rest/v1/",
                                            urls + " " + h.get("content-security-policy", "").lower())))
    policy = h.get("content-security-policy", "").lower()
    add("cognito", bool(re.search(r"amazoncognito\.com|cognito-idp\.|cognito-identity\.|amazon-cognito-identity|aws-amplify",
                                  urls + " " + policy)) or any(c.startswith("cognitoidentityserviceprovider.") for c in ck))
    add("gitlab", "_gitlab_session" in ck or "x-gitlab-meta" in h or "x-gitlab-feature-category" in h
        or ("/assets/webpack/" in urls and "gitlab" in urls))
    add("build-pipeline", "x-jenkins" in h or "docker-distribution-api-version" in h)
    add("k8s-ingress", "ingresscookie" in ck or "max-age=15724800" in h.get("strict-transport-security", "").lower())
    add("aws-edge", "awselb" in server or bool(ck & {"awsalb", "awsalbcors", "awsalbtg", "awsalbtgcors", "awselb"})
        or "cloudfront" in h.get("via", "").lower() or any(k.startswith(("x-amzn-", "x-amz-cf-", "x-amz-apigw-")) for k in h))
    return out
