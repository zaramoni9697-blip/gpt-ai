# APK তৈরি করার গাইড — Sentinel

> **এই রিপোতে APK বিল্ড ইতিমধ্যে টেস্ট করা হয়েছে।** GitHub Actions-এ বিল্ড
> সফল হয়েছে এবং একটি বৈধ `sentinel-debug.apk` (৩.৬ MB) তৈরি হয়েছে।

---

## ধাপ ১ — অ্যাকশন চালু করুন

1. ব্রাউজারে যান: **https://github.com/zaramoni9697-blip/gpt-ai/actions**
2. বাম দিকে **Build Android APK** ক্লিক করুন।
3. ডান দিকে **Run workflow ▾** → ব্রাঞ্চ `arena/e371ec96-gpt-ai` সিলেক্ট করুন → **Run workflow**।
4. ২ মিনিট অপেক্ষা করুন (সবুজ ✓ আসবে)।

## ধাপ ২ — APK নামান

1. সদ্য শেষ হওয়া রানটি খুলুন।
2. নিচে **Artifacts** সেকশনে **sentinel-debug-apk** ক্লিক করুন।
3. একটি ZIP নামবে → আনজিপ করুন → ভিতরে `sentinel-debug.apk`।

## ধাপ ৩ — ফোনে ইনস্টল

1. APK ফাইলটি ফোনে নিন (USB, Google Drive, WhatsApp — যেভাবে সহজ)।
2. ফাইল ম্যানেজার দিয়ে APK-তে ট্যাপ করুন।
3. "Unknown apps" অনুমতি দিন → **Install**।
4. অ্যাপ খুলুন — প্রথম স্ক্রিনে আপনার **Sentinel সার্ভারের URL** চাইবে।

---

## সার্ভার কোথায় পাবেন?

APK একটি **native shell** — এটির ভিতরে কোনো backend নেই। ফোন থেকে কাজ করতে
আপনার একটি চলমান Sentinel সার্ভার দরকার:

### অপশন A — নিজের কম্পিউটার (একই Wi-Fi)
```bash
pip install -r requirements.txt
python app.py
```
ফোনে URL দিন: `http://<আপনার-PC-এর-IP>:8080`
(যেমন `http://192.168.0.12:8080`)

> ডিবাগ APK-তে plain HTTP অনুমোদিত, তাই LAN-এ কাজ করবে।

### অপশন B — অনলাইন হোস্টিং (যেকোনো নেটওয়ার্ক থেকে)
Render / Railway / VPS-এ ডিপ্লয় করুন:

| সেটিং | মান |
|---|---|
| Build command | `pip install -r requirements.txt` |
| Start command | `gunicorn app:app --bind 0.0.0.0:$PORT` |
| Env: `SENTINEL_TOKEN` | একটি শক্তিশালী গোপন টোকেন |
| Env: `SENTINEL_ALLOWED_ORIGINS` | `https://zaramoni9697-blip.github.io,capacitor://localhost` |

তারপর APK-তে আপনার HTTPS URL দিন।

---

## রিলিজ (সাইনড/স্থায়ী) বিল্ড

প্রতিবার নতুন ট্যাগ দিলে APK স্বয়ংক্রিয়ভাবে GitHub Release-এ যুক্ত হয়:

```bash
git tag v1.0.0
git push --tags
```

এরপর **Releases** পেজে `sentinel-debug.apk` পাবেন।

> **নোট:** এটি একটি *debug* APK — ইনস্টল করা যায়, টেস্ট করা যায়। Play Store-এ
> দিতে চাইলে keystore দিয়ে signed *release* বিল্ড লাগবে; সেটি পরের ধাপ।

---

## ট্রাবলশুটিং

| সমস্যা | সমাধান |
|---|---|
| "App not installed" | পুরোনো ভার্সন আনইনস্টল করুন |
| "Connection failed" | URL ঠিক আছে? সার্ভার চালু? একই Wi-Fi? |
| সাদা স্ক্রিন | সার্ভার `X-Frame-Options` পাঠাচ্ছে — অ্যাপ ব্রাউজারে খুলতে বলবে |
| বাংলা ভয়েস নেই | ফোনের Settings → Language → Bengali voice ইনস্টল করুন |
| বিল্ড লাল ✗ | Actions → রান → লগ দেখুন; সাধারণত প্যাকেজ/নেটওয়ার্ক সমস্যা |

---

## এটা কীভাবে কাজ করে

```
mobile/www/index.html     ← প্রথম স্ক্রিন: সার্ভার URL জিজ্ঞাসা করে
android/                  ← Capacitor Android প্রকল্প (প্রি-বিল্ট, কমিটেড)
capacitor.config.json     ← webDir = mobile/www
.github/workflows/build-apk.yml → APK বিল্ড + যাচাই + আপলোড
```

বিল্ডের সময় workflow নিজেই APK যাচাই করে: ফাইল সাইজ, `AndroidManifest.xml`,
`classes.dex`, INTERNET permission এবং sha256 — সব জব সামারিতে লেখা হয়।
