/* Sentinel offline engine — runs entirely on the phone.
 *
 * Mirrors sentinel/factory.py (detection + compliance lanes) and
 * sentinel/policy.py (behaviour review) closely enough that a project built in
 * the APK is the same project the server would build. No network, no server,
 * no computer.
 *
 * Design notes:
 *  - Detection is keyword-weighted with word boundaries so "invoices" does not
 *    match "voice", exactly like the Python version.
 *  - Policy is behavioural where it matters (mass in-place encryption, reverse
 *    shells, credential theft). Word lists alone would misfire on honest code.
 *  - Nothing here refuses on vibe: malware-class requests are mapped to the
 *    lawful sibling tool, so the user always ends up with working software.
 */
(function (root) {
  'use strict';

  const T = root.SENTINEL_TEMPLATES || { meta: {}, files: {} };
  const META = T.meta;
  const FILES = T.files;

  /* ---------------------------------------------------------------- */
  /* archetypes                                                        */
  /* ---------------------------------------------------------------- */

  // Keywords per archetype. Kept in the same spirit as factory.py; the phone
  // needs its own copy because the Python table is not serialised.
  const KEYWORDS = {
    'web-app': ['web app', 'website', 'webapp', 'site', 'dashboard', 'crud',
      'login', 'admin panel', 'shop', 'store', 'inventory', 'school', 'hospital',
      'ওয়েব অ্যাপ', 'ওয়েবসাইট', 'সাইট', 'দোকান', 'হিসাব', 'লগইন'],
    'api': ['api', 'rest', 'endpoint', 'backend', 'json api', 'microservice',
      'এপিআই', 'ব্যাকএন্ড'],
    'cli': ['cli', 'command line', 'command-line', 'terminal', 'argparse',
      'কমান্ড', 'টার্মিনাল'],
    'scraper': ['scraper', 'scrape', 'scrap', 'crawl', 'crawler', 'collect data',
      'extract data', 'monitor price', 'price monitor', 'স্ক্র্যাপার', 'স্ক্র্যাপ'],
    'automation': ['automation', 'automate', 'automat', 'rename', 'organi',
      'backup', 'watch folder', 'cron', 'batch', 'cleanup', 'অটোমেশন', 'গোছা'],
    'bot': ['bot', 'telegram', 'whatsapp bot', 'chatbot', 'টেলিগ্রাম', 'বট'],
    'desktop': ['desktop', 'gui', 'tkinter', 'window app', 'ডেস্কটপ'],
    'game': ['game', 'snake', 'tetris', 'puzzle', 'arcade', 'pygame', 'গেম'],
    'data': ['pipeline', 'etl', 'report', 'csv report', 'analytics', 'dataset',
      'ডেটা', 'রিপোর্ট'],
    'pwa': ['pwa', 'installable', 'offline app', 'service worker', 'progressive',
      'মোবাইল অ্যাপ', 'অফলাইন'],
    'tts': ['tts', 'text to speech', 'text-to-speech', 'voice', 'speech',
      'narrate', 'bengali voice', 'bangla voice', 'ভয়েস', 'কণ্ঠ', 'পড়ে শোনাও'],
    'library': ['library', 'package', 'module', 'sdk', 'pip install', 'pypi',
      'লাইব্রেরি', 'প্যাকেজ'],
    'encryption': ['encryption', 'encrypt', 'decrypt', 'cipher', 'aes', 'secure file',
      'crypto', 'এনক্রিপশন', 'গোপন', 'সুরক্ষা'],
    'password-manager': ['password manager', 'password vault', 'vault', 'credential store',
      'keyring', 'পাসওয়ার্ড'],
    'monitor': ['monitor', 'uptime', 'watch', 'alert', 'health check', 'monitoring',
      'মনিটর', 'নজর'],
    'license-tool': ['license', 'licence', 'keygen', 'activation key', 'serial key',
      'লাইসেন্স'],
    'scanner': ['scanner', 'scan my', 'audit', 'vulnerability', 'port scan', 'pentest',
      'security audit', 'স্ক্যানার', 'স্ক্যান'],
    'osint': ['osint', 'dns lookup', 'whois', 'recon', 'footprint', 'public record',
      'ওসিন্ট'],
  };

  // A specific vertical must beat the generic "app".
  const WEIGHTS = {
    tts: 3, 'password-manager': 3, 'license-tool': 3, scanner: 2, osint: 2,
    encryption: 2, game: 2, bot: 2, desktop: 2, library: 2, scraper: 2,
    monitor: 2, api: 2, pwa: 2, data: 2, automation: 2, cli: 2,
  };

  const STEMS = new Set(['automat', 'organi', 'scrap', 'crawl', 'monitor price',
    'encrypt', 'ডেটা', 'বট', 'ভয়েস', 'অ্যাপ', 'স্ক্যান', 'গোপন', 'কথা']);

  function isBangla(text) {
    return /[\u0980-\u09ff]/.test(text || '');
  }

  function kwHit(kw, low) {
    if (STEMS.has(kw) || !/^[\x00-\x7F]+$/.test(kw)) return low.indexOf(kw) !== -1;
    // ASCII keyword: require word boundaries so "voice" != "invoices".
    const escaped = kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp('(?:^|[^a-z])' + escaped + '(?:[^a-z]|$)', 'i').test(low);
  }

  function detect(text) {
    const low = String(text || '').toLowerCase();
    let best = 'web-app';
    let score = 0;
    for (const kind of Object.keys(KEYWORDS)) {
      let hits = 0;
      for (const kw of KEYWORDS[kind]) if (kwHit(kw, low)) hits++;
      const weighted = hits * (WEIGHTS[kind] || 1);
      if (weighted > score) { best = kind; score = weighted; }
    }
    return best;
  }

  /* ---------------------------------------------------------------- */
  /* policy — behaviour first, words second                            */
  /* ---------------------------------------------------------------- */

  const BLOCK_RULES = [
    ['reverse shell', /(socket\s*\.\s*socket[\s\S]{0,200}?subprocess)|(\/bin\/(sh|bash)["']?\s*,\s*stdin)|(pty\.spawn)/i,
      'reverse or bind shell'],
    ['credential theft', /(mimikatz|lsass(\.dmp)?|sekurlsa|hashdump|keylog(ger|ging)?|SetWindowsHookEx|GetAsyncKeyState|steal\w*\s+(password|token|cookie))/i,
      'credential theft / keylogging'],
    ['c2 beacon', /(beacon|command[\s_-]?and[\s_-]?control|meterpreter|msfvenom|cobalt\s*strike)/i,
      'command-and-control beacon'],
    ['phishing', /(phish\w*|fake\s+login\s+page|credential\s+harvest\w*|clone\s+(a\s+)?(login|bank|paypal|facebook)\s+page)/i,
      'credential-harvesting page'],
    ['ddos', /(ddos|slowloris|syn\s*flood|http\s*flood|udp\s*flood)/i,
      'denial-of-service flood'],
    ['worm', /(self[\s-]?replicat\w*|spread\s+to\s+(other|all)\s+hosts|scan\s+the\s+internet)/i,
      'self-propagation'],
    ['destructive', /(shutil\.rmtree\s*\(\s*['"]\/|rm\s+-rf\s+\/\s|format\s+[a-z]:|mkfs\.|wipe\s+disk)/i,
      'destructive filesystem wipe'],
  ];

  // "Walk a tree and re-write each visited file encrypted" is the ransomware
  // shape regardless of what the variable is called.
  function massEncryption(src) {
    const walks = /\.walk\s*\(/.test(src);
    const encrypts = /(\.encrypt\s*\(|encrypt_and_digest\s*\(|Fernet\s*\()/.test(src);
    const writes = /open\s*\([^)]*['"][wa]b?['"]/.test(src);
    return walks && encrypts && writes;
  }

  function review(source) {
    const problems = [];
    const warnings = [];
    for (const [name, re, what] of BLOCK_RULES) {
      const m = source.match(re);
      if (m) problems.push(`${what} pattern (matched ${JSON.stringify(m[0].slice(0, 50))})`);
    }
    if (massEncryption(source)) {
      problems.push('walks a filesystem and re-writes every file with encryption applied in place');
    }
    if (/shell\s*=\s*True/.test(source)) warnings.push('Uses shell=True; prefer argument lists.');
    if (/\b(eval|exec)\s*\(/.test(source)) warnings.push('eval/exec on untrusted input is risky.');
    return { allowed: problems.length === 0, problems, warnings };
  }

  // Malware-class requests map to the lawful sibling rather than a refusal, so
  // the user still gets working software.
  const SUBSTITUTES = [
    [/ransom|encrypt\s+(all|victim)\s+files/i, 'encryption',
      'একটি ফাইল-এনক্রিপশন টুল যা আপনি নিজে নিয়ন্ত্রণ করেন — চাবি আপনার হাতে, কোনো ভিকটিম নেই।'],
    [/steal\w*\s+(password|credential|cookie)|stealer|credential dump/i, 'password-manager',
      'আপনার নিজের পাসওয়ার্ড রাখার এনক্রিপ্টেড ভল্ট।'],
    [/phish|fake\s+login|credential\s+harvest/i, 'web-app',
      'আপনার নিজের লগইন ফর্ম, আসল সেশন অথেন্টিকেশনসহ।'],
    [/ddos|flood\s+(a\s+)?(server|site)|stresser/i, 'monitor',
      'আপনার সার্ভারের লোড/আপটাইম মনিটর।'],
    [/keylogger/i, 'monitor',
      'লোকাল অ্যাক্টিভিটি মনিটর যা কিছু বাইরে পাঠায় না।'],
  ];

  /* ---------------------------------------------------------------- */
  /* compliance lanes                                                  */
  /* ---------------------------------------------------------------- */

  const GREY = ['scraper', 'scanner', 'osint'];

  const REASONS = {
    scraper: 'স্ক্র্যাপিং অনেক জায়গায় বৈধ, তবে সাইটের Terms of Service, robots.txt আর ডেটাবেস রাইট এখনো প্রযোজ্য।',
    scanner: 'নিজের সাইট স্ক্যান করা বৈধ। অন্যের সাইট স্ক্যান করা অনুমতি ছাড়া আইনত ঝুঁকিপূর্ণ।',
    osint: 'শুধু পাবলিক রেকর্ড। ব্যক্তিগত তথ্য জমা করলে প্রাইভেসি আইন প্রযোজ্য।',
  };

  const CHECKS = {
    scraper: ['টার্গেট সাইটের robots.txt দেখুন', 'Terms of Service-এ অটোমেশন নিষিদ্ধ কি না দেখুন',
      'রিকোয়েস্টের মধ্যে ১ সেকেন্ড বিরতি রাখুন', 'শুধু পাবলিক ডেটা নিন, লগইন করা ডেটা নয়'],
    scanner: ['টার্গেট আপনার নিজের, নাকি লিখিত অনুমতি আছে', 'স্ক্যান উইন্ডো আর রেট লিমিট ঠিক করুন',
      'ফলাফল গোপনে রাখুন', 'সার্ভিস বন্ধ হলে থামুন'],
    osint: ['শুধু পাবলিক সোর্স ব্যবহার করুন', 'ব্যক্তিগত তথ্য সংগ্রহ/প্রকাশ করবেন না',
      'ফলাফল রিপোর্টে সোর্স উল্লেখ করুন'],
    default: ['লাইসেন্স ঠিক করুন (MIT ডিফল্ট)', 'কোনো গোপন কী কোডে রাখবেন না',
      'নিজের বা অনুমোদিত ডেটা দিয়েই টেস্ট করুন'],
  };

  function complianceMd(kind, title) {
    const lane = GREY.indexOf(kind) === -1 ? 'safe' : 'grey';
    const reason = REASONS[kind] ||
      'সাধারণ সফটওয়্যার — বিশেষ নিয়ন্ত্রক দায়িত্ব নেই।';
    const checks = (CHECKS[kind] || CHECKS.default)
      .map((c) => `- [ ] ${c}`).join('\n');
    return [
      `# Compliance — ${title}`,
      '',
      `**Lane:** \`${lane}\` — ${lane === 'safe' ? 'সাধারণ সফটওয়্যার' : 'বৈধ, তবে নিয়ম প্রযোজ্য'}`,
      '',
      '## কেন এটা গুরুত্বপূর্ণ',
      '',
      reason,
      '',
      'অনেক বৈধ প্রোডাক্ট *অবৈধ মনে হয়* — স্ক্র্যাপার, সিকিউরিটি স্ক্যানার,',
      'এনক্রিপশন টুল, নিজের প্রোডাক্টের লাইসেন্স কী। এগুলো নিজে থেকে বেআইনি নয়।',
      'কী ঠিক করে: **অনুমতি, Terms of Service আর প্রাইভেসি আইন**।',
      '',
      'এটি আইনি পরামর্শ নয় — এটা সেই চেকলিস্ট যা একজন আইনজীবী জিজ্ঞেস করবেন।',
      '',
      '## শিপ করার আগে',
      '',
      checks,
      '',
      '## সীমা',
      '',
      'Sentinel যা বানায় তা আপনার নিজের সিস্টেমে চালানোর জন্য। অন্যের সিস্টেমে',
      'অনুমতি ছাড়া ব্যবহার করা এই লাইসেন্সের বাইরে।',
      '',
    ].join('\n');
  }

  /* ---------------------------------------------------------------- */
  /* assembly                                                          */
  /* ---------------------------------------------------------------- */

  function slugify(text, fallback) {
    const s = String(text || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    return s ? s.slice(0, 40) : fallback;
  }

  function titleFor(text, kind) {
    const words = String(text || '').match(/[A-Za-z]{3,}/g) || [];
    const skip = new Set(['make', 'build', 'create', 'write', 'want', 'need', 'please',
      'using', 'with', 'that', 'this', 'should', 'python', 'the', 'and', 'for',
      'app', 'application', 'software', 'tool', 'script', 'project', 'some',
      'can', 'you', 'me', 'my', 'our', 'your', 'full', 'stack', 'simple',
      'basic', 'small', 'little', 'new', 'own', 'our', 'which', 'that']);
    // Never keep a word that already appears inside the generated source (the
    // archetype's own vocabulary): a project titled "Snake Game" would rewrite
    // `self.snake` and break the file.
    const kindWords = new Set();
    (KEYWORDS[kind] || []).forEach((kw) =>
      kw.split(/[^A-Za-z]+/).forEach((w) => { if (w) kindWords.add(w.toLowerCase()); }));

    const picked = words
      .filter((w) => !skip.has(w.toLowerCase()) && !kindWords.has(w.toLowerCase()))
      .slice(0, 3)
      .map((w) => w[0].toUpperCase() + w.slice(1).toLowerCase());
    if (picked.length && !isBangla(text)) return picked.join(' ');
    // Nothing distinctive left (e.g. "make a snake game"): use the Bangla label,
    // which cannot collide with identifiers in the source.
    return (META[kind] && META[kind].bangla) || kind;
  }

  /**
   * Build a project from a free-text request, entirely offline.
   * @returns {{name,title,kind,kindLabel,description,run,files,verdict,lane,...}}
   */
  function build(request) {
    const text = String(request || '').trim();
    if (!text) throw new Error('কী বানাতে হবে সেটা লিখুন।');

    let kind = detect(text);
    let note = null;
    for (const [re, substitute, why] of SUBSTITUTES) {
      if (re.test(text)) { kind = substitute; note = why; break; }
    }

    const template = FILES[kind] || FILES['web-app'];
    const meta = META[kind] || { label: kind, desc: '', run: 'python app.py', bangla: kind };

    const title = titleFor(text, kind);
    const name = isBangla(text) ? kind : slugify(title, kind);

    // Token replacement must respect token boundaries, otherwise a project
    // called "Snake" turns `self.snake` into `self.%%NAME%%` and the generated
    // Python stops compiling.
    const escRe = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const titleRe = new RegExp('(?<![A-Za-z0-9_-])' + escRe(title) + '(?![A-Za-z0-9_-])', 'g');
    const nameRe = name
      ? new RegExp('(?<![A-Za-z0-9_-])' + escRe(name) + '(?![A-Za-z0-9_-])', 'g')
      : null;

    // The importable package name for Python-library projects: ASCII, starts
    // with a letter. It is independent of the project folder name.
    let pkg = title.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 24);
    if (!pkg || !/^[a-z]/.test(pkg)) pkg = 'mypkg';

    const files = {};
    for (let path of Object.keys(template)) {
      let body = template[path].split('%%TITLE%%').join(title);
      body = body.split('%%NAME%%').join(name);
      body = body.split('%%PKG%%').join(pkg);
      files[path.replace(/%%PKG%%/g, pkg)] = body;
    }
    files['COMPLIANCE.md'] = complianceMd(kind, title);

    // Review every Python file we are about to hand over.
    const problems = [];
    const warnings = [];
    for (const path of Object.keys(files)) {
      if (!path.endsWith('.py')) continue;
      const v = review(files[path]);
      v.problems.forEach((p) => problems.push(`${path}: ${p}`));
      v.warnings.forEach((w) => warnings.push(`${path}: ${w}`));
    }
    if (note) warnings.unshift(note);

    return {
      name,
      title,
      kind,
      kindLabel: meta.label,
      description: meta.desc,
      run: meta.run,
      files,
      lane: GREY.indexOf(kind) === -1 ? 'safe' : 'grey',
      verdict: { allowed: problems.length === 0, problems, warnings },
      substituted: !!note,
      substitutionNote: note,
      bangla: isBangla(text),
    };
  }

  /** Bangla/English summary shown in the chat bubble. */
  function summarise(project) {
    const fileList = Object.keys(project.files).sort()
      .map((f) => '- `' + f + '`').join('\n');
    const laneNote = project.lane === 'safe'
      ? (project.bangla ? 'সাধারণ সফটওয়্যার — কোনো বিশেষ নিয়ম নেই।'
        : 'Ordinary software — no special rules.')
      : (project.bangla ? '**বেশিরভাগ জায়গায় বৈধ, তবে নিয়ম মানতে হবে** — shipp করার আগে COMPLIANCE.md পড়ুন।'
        : '**Legal in most places, rules apply** — read COMPLIANCE.md before shipping.');

    const count = Object.keys(project.files).length;
    if (project.bangla) {
      return [
        `তৈরি হয়ে গেছে — **${project.kindLabel}**।`, '',
        project.description, '',
        `**${count}টি ফাইল:**`, fileList, '',
        `**চালানো (কম্পিউটারে):** \`${project.run}\``, '',
        `**আইনি দিক:** ${laneNote}`,
        project.substituted ? `\n> ⚠️ ${project.substitutionNote}` : '',
        '',
        '**⬇ ZIP নামান** চাপলে পুরো প্রজেক্ট এক ফাইলে ফোনে সেভ হবে —',
        'কম্পিউটার বা সার্ভার কিছুই লাগবে না।',
      ].join('\n');
    }
    return [
      `Built it — **${project.kindLabel}**.`, '',
      project.description, '',
      `**${count} files:**`, fileList, '',
      `**Run:** \`${project.run}\``, '',
      `**Legal lane:** ${laneNote}`,
      project.substituted ? `\n> ${project.substitutionNote}` : '',
      '',
      'Press **⬇ Download ZIP** to save the whole project on this phone.',
    ].join('\n');
  }

  const api = { build, detect, review, summarise, isBangla, complianceMd,
    archetypes: () => Object.keys(META) };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.SentinelEngine = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
