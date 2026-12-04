# SPDX-License-Identifier: AGPL-3.0-only
#
# Sets up the outside services for the spike, straight on their ports
# (127.0.0.1), not through fileOS:
#
# - Immich: the admin account, its public address (externalDomain), the end
#   of onboarding, a photo and the test video.
# - Jellyfin: the startup wizard, the admin account and a library on /media.
# - Home Assistant: onboarding and the admin account. The reverse proxy
#   settings are in hass/configuration.yaml, but Home Assistant 2026 moves
#   them to storage as "pending" and needs a person to confirm them in 5
#   minutes; promote_hass_http_config() in this file does that step.
# - Vaultwarden: nothing here. The test makes the account in the web vault.
#
# Run: python3 -I setup/setup.py .data/media   (from spikes/sw-proxy)
# Then: python3 -I setup/setup.py --promote-hass  (and restart hass)

import datetime
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

PASS = "spike-pass-1"


def req(method, url, body=None, headers=None, raw=False):
    h = {"content-type": "application/json"} if body is not None and not raw else {}
    h.update(headers or {})
    data = body if raw else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r) as resp:
            t = resp.read()
            return resp.status, (json.loads(t) if t[:1] in (b"{", b"[") else t)
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]


def immich(media):
    base = "http://127.0.0.1:2283/api"
    print(
        "immich sign-up",
        req(
            "POST",
            base + "/auth/admin-sign-up",
            {"email": "admin@spike.test", "password": PASS, "name": "Admin"},
        )[0],
    )
    _, login = req("POST", base + "/auth/login", {"email": "admin@spike.test", "password": PASS})
    auth = {"authorization": "Bearer " + login["accessToken"]}
    _, cfg = req("GET", base + "/system-config", headers=auth)
    cfg["server"]["externalDomain"] = "http://immich.fam.localhost:8080"
    print("immich externalDomain", req("PUT", base + "/system-config", cfg, headers=auth)[0])
    print(
        "immich admin onboarding",
        req(
            "POST", base + "/system-metadata/admin-onboarding", {"isOnboarded": True}, headers=auth
        )[0],
    )
    print(
        "immich user onboarding",
        req("PUT", base + "/users/me/onboarding", {"isOnboarded": True}, headers=auth)[0],
    )

    def upload(path, mime):
        b = "----spike" + uuid.uuid4().hex
        now = datetime.datetime.now(datetime.UTC).isoformat()
        parts = []
        for k, v in {
            "deviceAssetId": os.path.basename(path),
            "deviceId": "spike",
            "fileCreatedAt": now,
            "fileModifiedAt": now,
        }.items():
            parts.append(
                f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
            )
        with open(path, "rb") as f:
            data = f.read()
        parts.append(
            f'--{b}\r\nContent-Disposition: form-data; name="assetData"; filename="{os.path.basename(path)}"\r\nContent-Type: {mime}\r\n\r\n'.encode()
            + data
            + b"\r\n"
        )
        parts.append(f"--{b}--\r\n".encode())
        return req(
            "POST",
            base + "/assets",
            b"".join(parts),
            headers={**auth, "content-type": "multipart/form-data; boundary=" + b},
            raw=True,
        )

    print("immich photo", upload(os.path.join(media, "photo.jpg"), "image/jpeg"))
    print("immich video", upload(os.path.join(media, "test-720p.mp4"), "video/mp4"))


def jellyfin():
    base = "http://127.0.0.1:8096"
    print(
        "jellyfin configuration",
        req(
            "POST",
            base + "/Startup/Configuration",
            {"UICulture": "en-US", "MetadataCountryCode": "US", "PreferredMetadataLanguage": "en"},
        )[0],
    )
    req("GET", base + "/Startup/User")
    print(
        "jellyfin user", req("POST", base + "/Startup/User", {"Name": "admin", "Password": PASS})[0]
    )
    print(
        "jellyfin remote access",
        req(
            "POST",
            base + "/Startup/RemoteAccess",
            {"EnableRemoteAccess": True, "EnableAutomaticPortMapping": False},
        )[0],
    )
    print("jellyfin complete", req("POST", base + "/Startup/Complete")[0])
    client = 'MediaBrowser Client="spike", Device="spike", DeviceId="spike1", Version="1"'
    _, a = req(
        "POST",
        base + "/Users/AuthenticateByName",
        {"Username": "admin", "Pw": PASS},
        headers={"Authorization": client},
    )
    auth = {"Authorization": client + f', Token="{a["AccessToken"]}"'}
    url = (
        base
        + "/Library/VirtualFolders?name=Movies&collectionType=movies&paths=%2Fmedia&refreshLibrary=true"
    )
    print("jellyfin library", req("POST", url, {"LibraryOptions": {}}, headers=auth)[0])


def hass():
    base = "http://127.0.0.1:8123"
    client_id = "http://hass.fam.localhost:8080/"
    s, r = req(
        "POST",
        base + "/api/onboarding/users",
        {
            "client_id": client_id,
            "name": "Admin",
            "username": "admin",
            "password": PASS,
            "language": "en",
        },
    )
    print("hass user", s)
    if s != 200:
        return
    data = urllib.parse.urlencode(
        {"grant_type": "authorization_code", "code": r["auth_code"], "client_id": client_id}
    ).encode()
    _, t = req(
        "POST",
        base + "/auth/token",
        data,
        headers={"content-type": "application/x-www-form-urlencoded"},
        raw=True,
    )
    auth = {"authorization": "Bearer " + t["access_token"]}
    print(
        "hass core config", req("POST", base + "/api/onboarding/core_config", {}, headers=auth)[0]
    )
    print("hass analytics", req("POST", base + "/api/onboarding/analytics", {}, headers=auth)[0])
    print(
        "hass integration",
        req(
            "POST",
            base + "/api/onboarding/integration",
            {"client_id": client_id, "redirect_uri": client_id + "?auth_callback=1"},
            headers=auth,
        )[0],
    )


def promote_hass_http_config():
    # Makes the "pending" HTTP config (from configuration.yaml) the stable
    # one, as the confirm button in the Home Assistant UI would.
    code = (
        "import json;p='/config/.storage/http';d=json.load(open(p));"
        "x=d['data']['pending'];x['error']=None;d['data']['stable']=x;d['data']['pending']=None;"
        "json.dump(d,open(p,'w'),indent=2)"
    )
    subprocess.run(["docker", "compose", "exec", "hass", "python3", "-c", code], check=True)
    subprocess.run(["docker", "compose", "restart", "hass"], check=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--promote-hass"]:
        promote_hass_http_config()
    else:
        immich(sys.argv[1])
        jellyfin()
        hass()
