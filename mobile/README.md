# Sentinel Mobile (Android APK)

This folder makes the Sentinel console installable as a real Android app using
[Capacitor](https://capacitorjs.com/). The web UI stays in `sentinel/static/`;
Capacitor wraps it in a native Android shell.

## How the mobile app works

The APK is a **native shell around the Sentinel web console**, not a copy of the
backend. On first launch it asks for the URL of your Sentinel server, connects,
and then behaves like the web app — but with Android permissions, a proper app
icon, and offline shell caching.

Why this design:

- One codebase, no duplicated UI.
- The security logic (scope gate, runtime guard, policy engine) stays on the
  server where it can't be bypassed by unpacking an APK.
- New features appear on the phone without rebuilding the APK.

If you want a fully self-contained APK (backend bundled inside the phone), see
the "Standalone (advanced)" section at the bottom.

---

## Build the APK from GitHub (no Android Studio needed)

The workflow `.github/workflows/build-apk.yml` builds a debug APK on every push
to `main` or on manual dispatch.

1. Push this repo to GitHub (already done by Arena).
2. Open the repo → **Actions** tab.
3. Pick **Build Android APK** → **Run workflow**.
4. When it finishes, open the run and download the artifact
   **sentinel-debug-apk**. Unzip it → `app-debug.apk`.
5. Copy the APK to your phone and install it (enable *Install unknown apps*
   for your file manager first).

The same workflow also builds on version tags (`v1.0.0`) and attaches the APK
to the GitHub Release automatically.

## Build locally

Requires Node 20+, JDK 21 and Android SDK (or just Android Studio).

```bash
npm install
npx cap add android          # first time only
npx cap sync android
cd android && ./gradlew assembleDebug
# APK: android/app/build/outputs/apk/debug/app-debug.apk
```

## Pointing the app at your server

The first-launch screen asks for your Sentinel server URL, for example:

- `https://sentinel.example.com` — the deployment you run (Render/Railway/VPS)
- `http://192.168.0.12:8080` — the same Wi-Fi as your laptop

The URL is saved on the device. You can change it later from Settings.

> Android blocks cleartext HTTP by default. For a LAN IP over plain `http://`,
> the workflow enables cleartext in the debug manifest only. For production, use
> an HTTPS domain.

---

## Standalone (advanced)

To run the backend on the phone itself you would need to bundle Python for
Android (e.g. Chaquopy). That is a much larger build and the security guard's
subprocess model needs adapting. If you need that, open a GitHub issue on the
repo and describe your use case.

---

## Hosting the UI on GitHub Pages (optional)

`main` is currently served by Pages in *legacy* mode. To publish the **UI shell**
(no backend) via Actions instead:

1. Repo → Settings → Pages → Source: **GitHub Actions**.
2. Actions → **Publish UI shell to Pages (optional)** → Run workflow.

The workflow refuses to deploy if it finds a token or scope file, and the
published page asks each visitor for their own Sentinel server URL. Your scope,
findings and audit log never leave your machine.
