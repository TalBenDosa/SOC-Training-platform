# Phishing Investigation: סיכום ה-Playtest מ-2026-12-11

נכתב ע"י soc-phishing-lead. ענף `feat/phishing-investigation` (HEAD e20a84ca), מקומי בלבד, לא נדחף.
מקורות: 6 דוחות הבודקים (`C:/dev/phish-playtest/reports`), 40 ההגשות (ועוד 4 מקרים שה-ui tester שיחק בדפדפן), `grades.json` מהגרדר האמיתי, קבצי ה-case וה-key, `grade.ts`, הרכיבים, והרצת ה-gate (עובר נקי: 23 cases, 23 keys).
בנוסף הרצתי בעצמי "מבחן ניחוש" על כל 23 ה-keys עם הגרדר האמיתי (ללא flags, flag אחד לכל spot, ריסוס של כל ה-spots), כדי לבדוק אם אפשר לקבל ציון גבוה בלי לחקור.

רשימת התיקונים באנגלית למעצב: `research/phishing/PLAYTEST-2026-12-11-fixes.md`.

---

## 1. השורה התחתונה

התוכן עצמו טוב מאוד: הבודקים הבכירים שיבחו את הריאליזם (שעונים שמתיישבים עד השנייה, IBAN תקין, cloaking אמיתי, כותרות EOP ו-Gmail נכונות), והמקרים container-booking-reply, sso-session-page, voicemail-notification ו-supplier-remittance-update הם ברמה מקצועית. אבל הדף עדיין לא מבדיל בין רמות: 40 הגשות, ממוצע 99.3, 31 ציוני 100, כולל המתחיל, והבודק הבכיר פתר את כל 5 מקרי ה-Expert מהטיקט ומה-artifact בלבד, לפני שפתח כלי. יש לכך שלוש סיבות שאפשר לתקן: (1) הגרדר נדיב מדי: flag אחד "מוצא" כמה אינדיקטורים, ובמקרים לגיטימיים וספאם אין דרישה להוכחה בכלל; (2) הכלים, הטיקט וה-note של Message trace מוסרים את המסקנה במקום נתונים גולמיים; (3) רמת Expert כמעט לא קיימת בפועל: 4 מתוך 5 מקרי ה-Expert הם Advanced. ההמלצה: לא להראות לטל/לפרודקשן לפני גל 1 (גרדר ודליפה) וגל 3 (שכתוב המקרים יחד עם החלפת חמש החברות), ואז playtest חוזר עם אותם 6 בודקים.

---

## 2. ציונים לפי בודק ורמה

| בודק | Beginner | Intermediate | Advanced | Expert | הערה |
|---|---|---|---|---|---|
| newcomer (מתחיל) | 6 מקרים, ממוצע 98.7 | 2, ממוצע 100 | | | כולם בפסק דין נכון |
| tier1 | 2, ממוצע 100 | 6, ממוצע 99.2 | 2, ממוצע 99.5 | | |
| tier2 | | 1, 100 | 6, ממוצע 99.3 | 2, ממוצע 99 | |
| tier3 | | | 2, ממוצע 100 | 5, ממוצע 99.6 | "פתרתי כל Expert לפני שפתחתי כלי" |
| specialist | 1, 98 | 1, 100 | 2, ממוצע 97 | 2, ממוצע 100 | |
| ui (בדפדפן) | 100 | 100 | 100 | 100 | ניסיון ניחוש בלי flags: 38 |

הערות:
- הבודקים הם מודלי שפה ויודעים יותר מהפרסונה. הציונים הם תקרה עליונה, והאות האמיתי הוא ההערות.
- 3 ציונים נמוכים בנקודה או שתיים בגלל באג ב-play pack (README כתב `absent` במקום `no record` לשדה DMARC policy). זה באג של ערכת הבדיקה, לא של הדף.
- מבחן הניחוש שלי מאשר את התמונה:
  - ב-6 המקרים הלא זדוניים, פסק דין + פעולות נכונות, בלי שום flag, נותן 100. בשני מקרי ה-SMS (courier-tracking-text, mobile-plan-text) אין גם worksheet, כלומר ניחוש טהור שווה 100.
  - ב-14 מתוך 17 המקרים הזדוניים אפשר לקבל ציון מלא באינדיקטורים עם פחות flags ממספר האינדיקטורים הנדרשים.
  - ריסוס של כל ה-spots עם תווית אחת שגויה ("urgency") נותן עד 76 (parcel-address-text), לעומת 38 לניחוש בלי flags. ענישה של נקודה אחת לכל flag מיותר חלשה מדי.

---

## 3. התאמת רמות: 23 המקרים

B=Beginner, I=Intermediate, A=Advanced, E=Expert. "קל מדי" = הבודק פתר בלי הכלים שהרמה אמורה לדרוש.

| מקרה | רמה מוצהרת | מה הבודקים הרגישו | הראיה | רמה מוצעת |
|---|---|---|---|---|
| mailbox-storage-notice | B | newcomer: נכון, ה-worksheet קשה. specialist: נכון לפסק הדין, לא ל-worksheet | link text מול href גלוי; שדות sendingIp ו-dmarcPass לא מוגדרים | B, עם worksheet מודרך |
| parcel-address-text | B | newcomer: נכון | short link, אגרה, מספר נייד | B |
| staff-portal-login | B | newcomer: "המקרה הטוב ביותר למתחיל" | IP ב-address bar, form action | B |
| ergonomic-chair-sale | B | newcomer: קשה מדי, הקשה מכל 6. tier1: נכון | BCL, include chain, alignment של subdomain, אין תווית לספאם | I |
| streaming-payment-update | B | newcomer ו-ui: נכון | Flikwave, link mismatch, HTTP | B |
| social-page-notice | B | newcomer: נכון. tier1: אולי קל | cirlo בגוף המייל | B |
| authenticator-reregistration | I | tier1: נכון, בקצה העליון. specialist: נכון | QR, AD FS relay, sign-ins מה-IP של הפישינג | I (A אם scope וחשבונות נדרשים) |
| ceo-quick-task | I | newcomer: מדרגה הוגנת. tier1: קל מדי, דוגמת ספר | gift cards + freemail + Reply-To גלוי | B |
| courier-tracking-text | I | newcomer ו-tier1: נכון, "הכלים שינו את דעתי" | short link בבעלות המותג | I |
| mobile-plan-text | I | tier1: בערך נכון, קל מ-courier | short code, opt-out, הלקוחה מעולם לא נרשמה | B (המקרה הלא זדוני של Beginner ב-SMS) |
| wallet-activity-review | I | tier1: קל מדי. tier2: נכון | combo-squat, note מספר "contains a payments brand name" | I אחרי ניקוי ה-notes |
| contest-vote-text | I | tier1: נכון, מקרה טוב. ui: קל מדי | הקוד שלא התבקש בטיקט | I |
| container-booking-reply | A | tier2: "המקרה הטוב ביותר אצלי" | thread hijack, .pdf.js בארכיון מוצפן | A |
| voicemail-notification | A | tier1: פסק דין קל, תגובה A. tier2: נכון, קרוב ל-E | proxy beacon כל 60 שניות | A |
| sso-session-page | A | tier2, tier3: נכון ומצוין. ui: משחק קל ממה שנראה | הטיקט מספר "אישר push והדף נטען שוב"; לוג Okta ב-note | A |
| fintech-forum-programme | A | tier2, tier3: נכון | SPF fail על שולח לגיטימי, DMARC pass דרך DKIM | A |
| membership-renewal-hold | A | tier1: פסק דין I. tier2: קל מדי. specialist: I עליון | CAT:SPOOF בכותרת, ה-trace מוסר את התשתית האמיתית | I |
| wallet-sign-in-notice | A | tier2: קל מדי. specialist: I | הטיקט מוסר את רישום הטלפון ב-Intune ב-07:41 | I כמו שהוא; A אחרי שהעובדה עוברת לכלי |
| supplier-remittance-update | E | tier2: בין A ל-E. tier3: קל מדי. specialist: E | Reply-To גלוי בלקוח המייל, שם בעל חשבון לטבי | A כמו שהוא; E רק בגרסה בלי Reply-To |
| contract-signature-request | E | tier3: E אם ההחלטה נשענת על ה-thread. specialist: A | ה-thread, הלוח שנה וה-CRM כתובים ב-note | A כמו שהוא; E כשה-thread נבדק בעצמו |
| shared-file-viewer | E | tier2: A. tier3: נושא E, קצת קל | הכלי כותב "the address in the window was text drawn by" | A |
| corporate-card-alert-text | E | tier3: נכון ברעיון, פסק הדין קל | "Read him the code" | E, אם הגרדר יתגמל את ההבנה שהחשבון כבר נפרץ |
| network-message-page | E | tier3: נושא E, הטיקט מוסר. ui: קל מדי, I | הטיקט: "form submission ... to a host first seen yesterday" | A כמו שהוא; E כשהטיקט הוא רק דיווח המשתמשת |

המשמעות: אחרי ההעברות יש 7 Beginner, 7 Intermediate, 8 Advanced ו-Expert אמיתי אחד בלבד. רמת Expert צריכה בנייה מחדש (גל 4), לא רק תיקונים.

---

## 4. ממצאים מאושרים, לפי השפעה על הלמידה

### 1. הגרדר נותן קרדיט על אינדיקטורים שהלומד לא מצא
- **איפה:** `grade.ts`, מסך התוצאה. כל המקרים.
- **מה לא בסדר:**
  - flag אחד על spot "תופס" את כל האינדיקטורים על אותו spot, וכולם מקבלים קרדיט מלא אם התווית מתאימה לאחד מהם. למשל ב-sso-session-page על ה-address bar יושבים look-alike, new domain, open redirect ו-certificate.
  - במסך התוצאה, כל ה-spots של אינדיקטור שנמצא נצבעים "You found it", גם כאלה שלא נלחצו. ב-streaming-payment-update הבודק סימן רק את הכפתור (כ-Plain HTTP) וקיבל "נמצא" גם על ה-link text mismatch בטקסט.
- **תיקון:**
  - flag אחד = אינדיקטור אחד. התווית בוחרת את האינדיקטור; אם אף תווית לא מתאימה, חצי קרדיט לאינדיקטור נדרש אחד.
  - לאפשר עד 3 תוויות על אותו spot, כי באמת אלמנט אחד מראה כמה דברים.
  - "You found it" רק על spot שנלחץ.
  - ענישה חזקה יותר על flags מיותרים, יחסית לכמות ה-flags. כך ריסוס כבר לא משתלם.
  - ב-key: רשימת `accept` לתוויות חלופיות שאפשר להגן עליהן (למשל dkim_fail מול dmarc_fail כשאין חתימה).

### 2. פסק דין "לגיטימי" או "ספאם" לא דורש שום הוכחה
- **איפה:** 6 המקרים הלא זדוניים, `grade.ts`.
- **מה לא בסדר:**
  - עם 0 אינדיקטורים נדרשים, פסק דין + פעולה נותן 100. ב-SMS זה ניחוש טהור.
  - במייל זדוני, worksheet נכון ב-60% נחשב "הוכחה" גם כשהאימות לא מוכיח כלום (look-alike שעובר הכול).
  - זה סותר את כלל הראיות הרביעי של טל.
- **תיקון:**
  - "Cleared evidence": הלומד מסמן את מה שמנקה את ההודעה (short link בבעלות המותג, DKIM מיושר, thread קודם) ובוחר סיבה מתפריט קצר.
  - בלי ראיה כזו, פסק הדין נחשב ניחוש וחצי ניקוד, בדיוק כמו במקרה זדוני.
  - ה-worksheet נחשב הוכחה רק כשה-key מסמן שהאימות מכריע. החלטה של טל, ראו סעיף 6.

### 3. הכלים, הטיקט וה-notes מוסרים את המסקנה
- **איפה:** רוב המקרים. דוגמאות:
  - **שמות טכניקה בפלט "גולמי":** "SVG smuggling" ו-"Mark-of-the-Web was carried" (voicemail); "Windows hides known extensions" (container); "text drawn by boxlane-share.com" ו-"styled as a browser window" (shared-file-viewer).
  - **הערות reputation שהן מסקנה:** "one letter from a streaming brand", "contains a social-network brand with one letter missing", "resembles medcorehealth.org", "exact-domain spoofing of retail brands", "not an AD FS farm of record".
  - **קול מספר:** "which is why a template copied from an older genuine mail still works", "The CEO's real mailbox is...", "No request goes to flickwave.tv", "Genuine Cartwell mail last month arrived from...".
  - **טיקט שמבצע את הקורלציה:** ב-wallet-sign-in-notice רישום Intune ב-07:41; ב-network-message-page "form submission to a host first seen yesterday".
- **תיקון:**
  - כלים מחזירים נתונים, לא פרשנות. מנועי reputation נותנים קטגוריה או ציון.
  - הסברים עוברים ל-debrief.
  - ב-Advanced וב-Expert הטיקט הוא רק מה שהמשתמש אמר.
  - להרחיב את ה-gate עם רשימת מילים אסורות בפלט כלים.

### 4. ראיות שאינן מייל קבורות ב-note של Message trace, ואי אפשר לצטט אותן
- **איפה:** sso-session-page (לוג Okta), authenticator-reregistration (AD FS), wallet-sign-in-notice (Intune, Zscaler), supplier-remittance-update (ERP), contract-signature-request (חיפוש תיבה, לוח שנה, CRM), shared-file-viewer (Zscaler, Okta), voicemail-notification (beacons).
- **מה לא בסדר:**
  - הראיה המכריעה יושבת בטקסט חופשי בכלי שנקרא על שם מסירת מייל. ה-ui tester מצא את לוג Okta רק כי פתח כל לשונית.
  - שורות proxy, שורות לוג וערכי כלים לא ניתנים לסימון. לכן הקורלציה, שהיא עיקר העבודה, לא נכנסת לציון.
  - טבלת Proxy logs בדף מסתירה את עמודות bytes ו-userAgent, וה-debrief של voicemail מצטט גודל 1,482,915 bytes שהלומד לא רואה.
- **תיקון:**
  - כלים נפרדים עם שורות ושדות: Sign-in log (IdP), Endpoint events (EDR), Mailbox search (כולל פתיחת ההודעה הקודמת עם כותרות), Business records (ERP, CRM, MDM).
  - Message trace חוזר להיות שורות מסירה.
  - כל שורה בכלי ניתנת לסימון כ-"Evidence pin".
  - אזור זמן על כל עמודת זמן, ו-bytes ו-UA גלויים.

### 5. רמת Expert לא קיימת בפועל, ו-Reply-To מוצג בלקוח המייל
- **איפה:** 5 מקרי ה-Expert, `ArtifactViews.tsx` (שורה 88).
- **מה לא בסדר:**
  - tier3 פתר את כולם מהטיקט ומה-artifact.
  - הפרטים שבאמת דורשים מומחה לא נדרשים לציון: החלפת ספרה בטלפון בחתימה, שעת יצירת ה-PDF, מטרת הקוד ב-SMS, ה-markup של BitB.
  - Reply-To מוצג באזור הכותרת של המייל. Outlook ו-Gmail לא מציגים אותו ב-reading pane, וזה הופך כל BEC לקל.
- **תיקון:** ראו סעיף 5 (הצעה לכל רמה). בקצרה:
  - הראיה המכריעה רק בנתוני כלים גולמיים.
  - ציון על scope ועל יעדי התגובה.
  - Reply-To רק בכותרות, או בתצוגת "Reply" שמראה לאן התשובה תלך, כמו בלקוח אמיתי.
  - יותר תאומים לגיטימיים.

### 6. רשימת ה-`skills` דולפת את התשובה
- **איפה:** כל קובץ case (קוד שנשלח לדפדפן). מוצג רק ב-debrief, אבל נקרא מקוד העמוד.
- **מה לא בסדר:** דוגמאות: "E-signature requests that are genuine", "Closing a reported legitimate mail", "When not to raise an incident", "Recognising a brand's real mail", "Vendor email compromise". זו דליפת תשובה מלאה.
- **תיקון:** להעביר ל-key, להחזיר מה-grade API, ושה-gate ייכשל אם יש `skills` בקובץ case.

### 7. ה-worksheet לא מוגדר טוב ויושב בלשונית אחרת
- **איפה:** `grade.ts` (AUTH_FIELDS), `PhishInvestigation.tsx`.
- **מה לא בסדר:**
  - **dkimValid** מוגדר "a key is published for s= and d=". זה שגוי: חתימה עוברת רק אם ה-bh וה-b מאומתים מול המפתח (RFC 6376 §6.1.3). אף מקרה לא כולל חתימה קיימת שנכשלת. CASE-DESIGN עדיין מתאר את ergonomic-chair-sale כ-"DKIM body-hash failure", אבל ה-key הנוכחי אומר שהכול עובר.
  - **sendingIp:** "the hop that entered our gateway" לא מוגדר. במקרים עם X-Originating-IP או ESMTPSA יש שני מועמדים.
  - **dmarcPass כשאין רשומת DMARC:** לפי RFC 7489 ו-RFC 9989 (מאי 2026, מחליף את 7489) DMARC לא מוחל בכלל, ו-EOP כותב `bestguesspass` או `none`. כן/לא לא יכול לבטא "לא נבדק". שני בודקים השאירו את השדה ריק.
  - **alignment:** לא נאמר relaxed או strict, ולא אם subdomain מיושר. שלושה בודקים ניחשו.
  - ה-worksheet בלשונית "Findings", הכותרות והפקודות בלשונית "Tools". מעבר בין לשוניות מאבד את המקום בכותרת של 62 שורות.
- **תיקון:**
  - הגדרות מדויקות בשפה פשוטה.
  - DMARC result עם שלוש אפשרויות: pass, fail, none (אין רשומה).
  - dkimValid לפי החלטת טל על Authentication-Results.
  - worksheet צמוד לכלים, עם click-to-fill מערך בכותרת.
  - ב-Beginner, אחרי ההגשה, להציג את "החותמת של ה-gateway" ליד התשובות.

### 8. ספאם ולגיטימי: אין הנחיה מה לסמן, אין תווית
- **איפה:** ergonomic-chair-sale, mobile-plan-text, fintech-forum-programme.
- **מה לא בסדר:**
  - BCL, Precedence: bulk ו-List-Unsubscribe ניתנים ללחיצה, אבל אין להם תווית.
  - התווית mass_recipients היא "Many hidden recipients", וזה לא מה ש-Precedence: bulk מראה.
  - שלושה בודקים לא ידעו אם 0 flags זו תשובה נכונה.
  - הגבול בין ספאם ללגיטימי לא מוגדר בדף ("האם נרשמה?").
- **תיקון:**
  - שורת הסבר בבחירת פסק הדין.
  - תווית "Bulk marketing signals".
  - "Cleared evidence" (ממצא 2).
  - בטיקט, העובדה שמכריעה בין ספאם ללגיטימי (נרשמה או לא).

### 9. פעולות התגובה לא מתאימות לערוץ, וחסרות הפעולות האמיתיות
- **איפה:** אותן 12 פעולות לכל המקרים.
- **מה לא בסדר:**
  - ב-SMS מוצעים purge ו-mail gateway.
  - חסרות פעולות אמיתיות:
    - לפנות לעובד שכבר ענה (ceo-quick-task);
    - לעצור תשלום או להקפיא שינוי ספק (supplier);
    - להודיע לשותף שתיבתו נפרצה (supplier, shared-file-viewer);
    - לבטל sessions ו-tokens ב-AWS וב-GitHub (sso);
    - לבדוק אילו MFA methods נרשמו (authenticator);
    - לחסום מספר או sender ID בטלפונים המנוהלים, ולדווח למפעיל;
    - להתקשר לבנק במספר שעל הכרטיס (corporate-card);
    - לחסום את ה-URL המדויק ולא את שירות ה-hosting (network-message-page).
  - reset_credentials לא אומר של מי. ב-authenticator יש שני חשבונות שלא מזוהים בשום כלי.
- **תיקון:**
  - קטלוג פעולות לפי ערוץ.
  - פעולות עם יעד: איזה דומיין, איזה חשבון, איזה host.
  - שלב Scope ב-Advanced וב-Expert.

### 10. תפריט התוויות: 43 תוויות, לא מסונן לערוץ, וחסרות תוויות
- **איפה:** ה-popover של ה-flag.
- **מה לא בסדר:**
  - התפריט מקובץ למשפחות (optgroup), כך שהוא לא לגמרי "שטוח" כמו שנכתב. אבל אין סינון לפי ערוץ (SPF ו-DKIM מוצעים ב-SMS), אין חיפוש, ותוויות ארוכות נחתכות ב-popover של 320px.
  - חסרות תוויות:
    - "מתחזה לעמית ממספר חדש";
    - "תוכנת שליחה או שרת שהשולח האמיתי לא משתמש בהם" (PHPMailer, Roundcube). היום מסומן כ-brand_inconsistency, וזה מופיע ב-debrief כשורה כפולה ומבלבלת;
    - "cloaking מול sandbox".
- **תיקון:** תפריט מסונן לפי ערוץ, עם חיפוש, ברוחב מלא, ועם שורת עזרה ניטרלית לכל תווית. להוסיף את התוויות החסרות.

### 11. פגמי key וראיות שלא נגישות בדף
- **membership-renewal-hold:** `CAT:SPOOF` (h4) לא מוגדר כ-spot של dmarc_fail. tier2 סימן אותו בדיוק כך, והפסיד גם את האינדיקטור וגם נקודה כ-"benign".
- **sso-session-page:**
  - open_redirect מוגדר על ה-address bar, שלא מכיל את go.meetro.io.
  - ה-URL של ה-lure (go.meetro.io) וה-intel שלו (CAPTCHA, ה-u= parameter) לא מופיעים בכלי URLs. ה-debrief מצטט אותם.
- **container-booking-reply ו-voicemail-notification:** intel של URL ה-payload ושל ה-C2 קיים בנתונים, אבל הכלי לא מציג אותו, כי הוא מציג רק URLs מה-artifact.
- **streaming-payment-update:** כלי URLs מאחד URL שמופיע פעמיים, ולכן קישור הטקסט לא מופיע ליד הכפתור.
- **ה-hop המקורי לא ניתן ללחיצה:** container (203.0.113.93, ESMTPSA) ו-voicemail (203.0.113.104, Roundcube HTTP POST). זו הראיה החזקה ביותר שהשולח נפרץ.
- **נדחה:** ה-ui tester כתב ש-x-bxp-owner לא מופיע בשום כלי. הוא מופיע, בשורת ה-network של כלי URLs.

### 12. סתירות בין רשומות (נבדקו אחת אחת)
- **network-message-page:** proxy log מראה OPTIONS preflight לפני POST, אבל ה-source הוא `<form method="POST">` רגיל. שליחת טופס רגילה אף פעם לא מייצרת preflight. מאושר.
- **corporate-card-alert-text:** הודעת "me" בתוך thread של sender ID אלפאנומרי ב-iOS. iPhone לא מאפשר לענות לשולח כזה. מאושר.
- **sso-session-page:** אירוע auth_via_mfa ב-Okta מראה UA של Windows. ב-AiTM כמו Evilginx ה-proxy מעביר את ה-UA של הקורבן, וה-UA של התוקף מופיע רק כש-cookie גנוב נשלח שוב (אירועי ה-SSO ל-AWS ול-GitHub). מאושר. התיקון גם מלמד דבר אמיתי: IP של התוקף עם UA של הקורבן.
- **IP כפול:** 203.0.113.131 הוא AS64539 בארה"ב ב-network-message-page ו-AS64536 בספרד ב-supplier-remittance-update. מאושר.
- **ARC חלקי:** ARC-Seal ו-ARC-Message-Signature בלי ARC-Authentication-Results ב-3 מקרים (wallet-activity-review, contract-signature-request, supplier-remittance-update). זה set לא תקין לפי RFC 8617. מאושר, ותלוי בהחלטה על Authentication-Results.
- **מחרוזות DKIM:** ב-ergonomic-chair-sale ה-`b=` בכותרת זהה למחרוזת ה-`p=` ב-DNS, ונגמר ברצף מקלדת (qwerty, asdf, zxcv). ב-ceo-quick-task וב-social-page-notice יש מחרוזות שחוזרות. המתחיל הבחין בזה בעצמו. מאושר.
- **membership-renewal-hold:** עותק שנמצא ב-quarantine נושא hop של מסירה לתיבה ("with HTTPS") ו-EndToEndLatency. מאושר, מניסיון.
- **Let's Encrypt:** 16 תעודות עם R10 או R11 מדצמבר 2026. מאז 27 במאי 2026 הפרופיל classic מנפיק מהדור Y (YR1, YR2, YE1, YE2). מאושר, נמוך.
- **M365 DKIM:** selector1 מוצג כ-TXT ישיר. בפועל זה CNAME ל-Microsoft. מאושר, נמוך.
- **זמנים:** זמני ה-proxy בלי אזור זמן, מול Okta ב-UTC. מאושר.
- **Thread-Index על הגשת Postfix:** נדחה כפגם. סביר אם התוקף משתמש ב-Outlook מול SMTP. מומלץ להוסיף X-Mailer תואם.

### 13. ממשק ומסך הרשימה
- **מתחת ל-1280px:** הפאנל לא sticky, והגלילה קופצת בכל מעבר כלי. מאושר מהקוד.
- **בטלפון:** טבלת ה-proxy לא קריאה (עמודת ה-url ברוחב של 3 תווים), וה-address bar נחתך.
- **"Report a problem":** מכסה את כפתור Look up ואת שורת ה-hover URL.
- **popover:** מכסה את הטקסט שסומן.
- **note של trace:** שובר מילים באמצע (break-all על טקסט רגיל).
- **"1 days":** צריך "1 day".
- **סימון flag:** "!" קטן, בלי התווית.
- **מסך הרשימה:**
  - אין "Start here";
  - הכרטיס מציג את הציון הטוב ביותר, ולא את הניסיון הראשון (שני ניסיון בא אחרי שראית את ה-key);
  - אין סימון "רמה הושלמה". לא מספרים, לפי הכלל שלך: בלי ספירות תוכן ללומד.

### 14. ערכת ה-playtest עצמה
- `scripts/phish-playpack.ts` כתב `absent` במקום `no record`.
- ה-pack חושף נתונים שהדף מסתיר: bytes ו-UA של proxy, ו-intel של URLs שלא נגישים בדף.
- כלומר מי ששיחק מה-pack ראה יותר ממי ששיחק בדפדפן. צריך ליישר לפני ה-playtest הבא.

נספח א' (סוף המסמך) מפרט כל ממצא של כל בודק: מאושר, חלקי או נדחה.

---

## 5. ההצעה: איך הדף משרת כל רמה

כל ההצעות שומרות על ארבעת כללי הראיות שלך: כותרות גולמיות ו-worksheet, תאומים לשני הכיוונים, sandbox גולמי עם cloaking שמוכח ב-proxy, ופסק דין בלי ראיה = ניחוש.

### Beginner: ללמוד לראות ולהוכיח
- **worksheet מודרך:**
  - שורת הסבר פשוטה לכל שדה, למשל: "Aligned = אותו ארגון כמו כתובת ה-From שהקורא רואה".
  - כפתור "where to find it" שמדגיש את השורה בכותרת.
  - click-to-fill.
  - אחרי ההגשה, החותמת של ה-gateway ליד התשובות.
  - משפט אחד שחוזר: "דומיין look-alike של התוקף יכול לעבור SPF, DKIM ו-DMARC".
- **glossary בריחוף על ערכי כותרת** (AuthAs Anonymous, SFV, BCL, PHPMailer): מה זה, בלי לומר אם זה חשוד.
- **תפריט תוויות לפי ערוץ:** בערך 15 תוויות ב-SMS, ולא 43.
- **ספאם ולגיטימי:** משפט הנחיה בבחירת פסק הדין, ו-"Cleared evidence".
- **הרכב המקרים:** mobile-plan-text יורד ל-B (ספאם פשוט), ergonomic-chair-sale עולה ל-I, ceo-quick-task יורד ל-B.

### Intermediate: מדרגה אמיתית
- פסק הדין לא ניתן לניחוש מגוף ההודעה לבד. לפחות ראיה מכריעה אחת רק בכלי (WHOIS, redirect, QR, בעלות על short link, Reply-To בכותרות).
- הטיקט לא מבצע קורלציה.
- מלכודות worksheet: X-Originating-IP מול hop הכניסה, subdomain alignment.
- membership-renewal-hold ו-wallet-sign-in-notice יורדים ל-I (כמו שהם).
- מקרה BEC חדש במקום ceo-quick-task: הסטת משכורת מדומיין look-alike פנימי, בלי gift cards.

### Advanced: הוכחה טכנית ו-scope
- הראיה המכריעה בכותרות, ב-DNS, ב-attachment, ב-proxy או ב-Sign-in log.
- שלב Scope: לבחור מתוך שורות הכלים את החשבונות, ה-hosts והנמענים שנפגעו (בחירה, לא טקסט חופשי), עם ציון.
- פעולות עם יעד.
- Evidence pins על שורות בכלים, כדי שהקורלציה תקבל ציון.
- **למה זה לא הופך ללא הוגן:** כל ראיה קיימת בכלי, עם שדות ואזור זמן. ה-debrief אומר בדיוק באיזו שורה.

### Expert: קשה יותר בלי להיות לא הוגן
- **ראיות רק בנתונים גולמיים:** ה-artifact נקי, ה-Reply-To לא מוצג בלקוח, הטיקט הוא רק דברי המשתמש.
- **בלי מסקנות ב-notes:** ה-thread הקודם נפתח כהודעה עם כותרות, לוג Okta כשורות JSON, ERP כרשומה.
- **ציון:** פסק הדין שווה פחות; scope ויעדי התגובה שווים יותר. לדוגמה:
  - לעצור את התשלום ולהתקשר למספר מה-ERP, לא מהמייל;
  - לבטל sessions ב-AWS וב-GitHub;
  - להבין שקוד ה-SMS נוצר כי מישהו כבר מחובר לחשבון הבנק.
- **גרסאות Expert מוצעות:**
  - **supplier:** בלי Reply-To. התוקף עונה מהתיבה הפרוצה, ושם בעל החשבון תואם. נשארים רק החלפת הספרה בטלפון, שעת ה-PDF וחובת התהליך.
  - **contract:** ה-thread מ-1 בדצמבר נבדק כהודעה. בגרסת תאום, ה-thread עצמו מגיע מ-look-alike.
  - **network-message:** הטיקט מתחיל רק מדיווח המשתמשת, וצריך למצוא את ה-POST ב-proxy.
  - **corporate-card:** בלי "Read him the code". הלומד צריך לראות שמטרת הקוד סותרת את התירוץ.
- **יותר תאומים לגיטימיים, באותה תשתית:**
  - הודעת אבטחה אמיתית ומפחידה מספק (CASE-DESIGN הבטיח אותה, ואינה קיימת);
  - מעטפת Inkpath אמיתית מול מעטפת Inkpath שנשלחה מחשבון אמיתי של תוקף;
  - SMS של שליח אמיתי מול sender ID מזויף שנוחת באותו thread;
  - הודעת quarantine אמיתית של M365 מול מזויפת.
  - יעד: בערך 40% לא זדוניים ב-Expert.
- **מלכודת Authentication-Results (אם תאשר את אפשרות ב' בסעיף 6):** כותרת AR מזויפת שהתוקף שתל מתחת ל-hop של ה-gateway שלנו. רק החותמת של ה-authserv-id שלנו נחשבת (RFC 8601 §5).

### זרימת החקירה (כל הרמות)
- worksheet ליד הכלים, לא בלשונית אחרת.
- כל שורה בכלי ניתנת לסימון.
- Message trace רק למסירה. כלים נפרדים ל-IdP, EDR, Mailbox search ו-Business records.
- פעולות לפי ערוץ.
- מסך רשימה עם "Start here" לבאים חדשים, "Continue" לממשיכים, וסימון "Level complete" (בלי מספרים). הכרטיס מציג את הניסיון הראשון.
- פאנל כלים בגובה קבוע, טבלאות כרטיסים בטלפון.

---

## 6. החלטות שהן שלך

1. **Authentication-Results (הכלל הראשון שלך מ-2026-12-08).** ארבעה בודקים ביקשו להחזיר את הכותרת. בכל מייל אמיתי ב-Exchange Online וב-Gmail היא שם, והיא הדבר הראשון שאנליסט קורא. האפשרויות:
   - **א'. להשאיר כמו היום:** הדף אומר במפורש "you are the gateway, the stamps were removed", ואחרי ההגשה ה-debrief מציג את החותמת. ARC-Seal ו-ARC-Message-Signature יורדים (set חלקי הוא שגיאה), ו-dkimValid משנה שם ל-"DKIM key published".
   - **ב'. לפי רמה (ההמלצה שלי):**
     - Beginner ו-Intermediate רואים AR, ARC מלא ו-Received-SPF. ה-worksheet נהיה "check the gateway's verdict against DNS", וכך לומדים לקרוא כותרת אמיתית.
     - Advanced ו-Expert מקבלים כותרות בלי חותמות, ומוכיחים לבד.
     - ב-Expert: מלכודת AR מזויף שהתוקף שתל.
   - **ג'. AR בכל המקרים:** ה-worksheet הופך לאימות של החותמת, וב-Expert יש מקרים שבהם החותמת לא מספיקה.
2. **"Cleared evidence" לפסק דין לא זדוני:** הרחבה של הכלל הרביעי שלך גם ללגיטימי ולספאם. ממליץ כן.
3. **ה-worksheet כהוכחה:** רק כשהאימות מכריע (כמו spoof של הדומיין המדויק), ולא בכל מייל. ממליץ כן.
4. **שלב Scope ופעולות עם יעד ב-Advanced וב-Expert:** שלב חדש בזרימה. ממליץ כן.
5. **הזזת רמות ובניית Expert מחדש:** לאשר את טבלת סעיף 3. עד שגרסאות ה-Expert מוכנות, להציג את Expert עם מקרה אחד, או לא להציג. ממליץ לבנות לפני שחרור.
6. **עזרה ל-Beginner:** glossary בריחוף, worksheet מודרך, וחשיפת החותמת אחרי ההגשה. זה לא חושף תשובה. ממליץ כן.
7. **Reply-To רק בכותרות או בתצוגת Reply, כמו בלקוח אמיתי:** משנה את קושי ה-BEC בכל הרמות. ממליץ כן.
8. **XP:** היום הדף לא נותן XP (התקדמות נשמרת רק במכשיר). לתת XP בצד השרת, רק על הניסיון הראשון? ממליץ כן, בגל נפרד.

---

## 7. תוכנית עבודה בגלים

**גל 1: גרדר, דליפה וממשק. קוד בלבד, לא נוגע בתוכן המקרים.**
- skills עוברים ל-key.
- כלל flag אחד = אינדיקטור אחד, תוויות מרובות, "You found it" רק על מה שנלחץ, ענישה יחסית, `accept`.
- הגדרות ה-worksheet ו-DMARC result עם שלוש אפשרויות.
- worksheet ליד הכלים.
- טבלת proxy עם bytes, UA ואזור זמן.
- כלי URLs מציג את כל המקומות ואת כל ה-intel.
- תיקוני ממשק (גלילה, טלפון, pill, popover, break-all, "1 days").
- הרחבות gate.
- תיקון ערכת ה-playtest.
- אחרי הגל: tsc, vitest של grade, gate, ובדיקה בדפדפן.

**גל 2: אחרי ההחלטות שלך. מודל הנתונים.**
- Authentication-Results לפי ההחלטה.
- כלים חדשים: Sign-in log, Endpoint events, Mailbox search, Business records.
- Evidence pins.
- "Cleared evidence".
- קטלוג פעולות לפי ערוץ ופעולות עם יעד.
- שלב Scope.
- תפריט תוויות לפי ערוץ, עם חיפוש ועם התוויות החדשות.

**גל 3: שכתוב כל 23 המקרים, יחד עם החלפת חמש החברות.**
- ההחלטה שלך מ-2026-12-11 (ארגונים בדיוניים ומגוונים במקום NexaCorp, GlobalLogis, MedCore, RocketStack ו-QuantumBank) נוגעת באותם קבצים בדיוק. לכן שתי העבודות רצות באותו גל, וכל מקרה נפתח פעם אחת.
- אם עבודת ההחלפה כבר התחילה אצל המעצב, לעצור ולמזג אותה לתוך הגל הזה.
- בגל:
  - ניקוי notes ושמות טכניקה;
  - העברת הראיות לכלים החדשים;
  - הטיקטים בלשון המשתמש;
  - תיקון כל הסתירות מסעיף 4.12;
  - תיקון ה-keys (CAT:SPOOF, open_redirect, accept);
  - הזזת הרמות;
  - שינוי Reply-To (אם תאשר);
  - בדיקת דומיינים חדשים ורישום ב-CASE-DESIGN.md.

**גל 4: Expert ותאומים.**
- ארבע גרסאות Expert.
- ארבעה תאומים לגיטימיים.
- מקרה BEC חדש ל-Intermediate.
- הכול דרך soc-phishing-case-designer, וסקירה שלי לפני קבלה.

**גל 5: בדיקה חוזרת.**
- playtest עם אותם 6 בודקים, ב-pack שמשקף בדיוק את הדף.
- soc-ux-ui-reviewer ו-hts-copy-clarity על הזרימה החדשה.
- soc-security-assessor על פיצול ה-key והגרדר.
- ואז אליך.

---

## נספח א': כל ממצאי הבודקים, מאוחדים

מאושר = נבדק מול הקוד או המקור ונכון. חלקי = נכון בחלקו. נדחה = לא נכון, עם הסיבה.

| ממצא (מי העלה) | סטטוס | הסיבה |
|---|---|---|
| `skills` חושף פסק דין (newcomer, tier1) | מאושר | נמצא בקובץ ה-case בצד הלקוח |
| אין Authentication-Results, Received-SPF, ARC-AR (כולם חוץ מ-newcomer, וגם הוא חיפש) | חלקי | מכוון, לפי כלל 1 שלך. ה-ARC החלקי הוא פגם אמיתי. החלטה 1 |
| dkimValid מוגדר שגוי (specialist, tier2) | מאושר | RFC 6376 §6.1.3: מפתח קיים לא אומר שהחתימה עוברת |
| sendingIp לא מוגדר (specialist, newcomer) | מאושר | ב-ceo ובאימות ה-MFA יש שני מועמדים. הניסוח צריך "ה-from של ה-Received שהוסיף ה-MX שלנו, קריאה מלמטה למעלה" |
| dmarcPass בלי רשומה (specialist, newcomer, ui) | מאושר | RFC 7489 §6.6.3, RFC 9989; EOP bestguesspass |
| alignment ו-subdomain (newcomer, tier1, specialist) | מאושר | אין הגדרה. fintech מסמן spfAligned=true עם SPF fail, וזה נכון לניסוח הנוכחי אבל מבלבל |
| RFC 9989 מחליף את 7489 (specialist) | מאושר | פורסם במאי 2026. לעדכן את טקסטי ה-worksheet וה-debrief |
| M365 DKIM כ-CNAME (specialist) | מאושר, נמוך | |
| Let's Encrypt דור Y (specialist) | מאושר, נמוך | classic עבר ב-27 במאי 2026 |
| quarantine עם hop מסירה (specialist) | מאושר, בינוני | מניסיון. אין מסירה לתיבה |
| cross-tenant headers ב-supplier (specialist) | חלקי | לא אומת מול דוגמה אמיתית. לבדוק מול header אמיתי לפני שינוי |
| Message-ID של Postfix ו-PHPMailer (specialist) | מאושר, נמוך | |
| b= ו-bh= לא נראים base64 אמיתי (specialist, newcomer) | מאושר | b= זהה ל-p= ב-ergonomic, ורצפים חוזרים |
| DNS לא מראה "אין רשומה" (specialist) | חלקי | כלי DNS query בדף מדפיס NXDOMAIN. כלי Domain lookup פשוט משמיט את השורה |
| OPTIONS preflight (tier3) | מאושר | form רגיל |
| תשובה ל-sender אלפאנומרי ב-iOS (tier3) | מאושר | |
| UA של Evilginx (tier3) | מאושר | |
| 203.0.113.131 עם שני ASN (tier3) | מאושר | |
| Reply-To מוצג בלקוח (tier3) | מאושר | Outlook ו-Gmail לא מציגים אותו בקריאה |
| "Read him the code" הופך את המקרה לקל (tier3) | מאושר | |
| חסרות פעולות: payment hold, partner, downstream sessions, carrier, bank call (tier2, tier3, ui, tier1, newcomer) | מאושר | |
| Okta ו-AD FS ו-ERP ב-note של trace (tier1, tier2, tier3, specialist, ui) | מאושר | |
| notes עם מסקנות (newcomer, tier1, tier2, tier3) | מאושר | ראו רשימה בממצא 3 |
| "SVG smuggling" בדוח ה-attachment (tier1, tier2) | מאושר | |
| הטיקט מוסר את הקורלציה (tier2, specialist, tier3) | מאושר | wallet-sign-in, network-message, sso |
| ה-hop המקורי לא ניתן ללחיצה (tier2) | מאושר | container, voicemail |
| אין spot ל-open redirect (tier2, tier3, ui) | מאושר | ה-key מצמיד אותו ל-address bar, וזה שגוי |
| אין spot לרשימת הנמענים, mass_recipients (newcomer) | מאושר | |
| אין spot ל-"DKIM חסר" (tier1, tier2) | חלקי | מכוון (CASE-DESIGN: עובדה בלי identifier נמצאת רק ב-worksheet). אבל CAT:SPOOF צריך להיות spot מקובל |
| הגרדר נדיב (ui, וגם העובדה שבדקת) | מאושר | מבחן הניחוש שלי |
| "הגרדר קיבל תווית קרובה" (ui, contest-vote) | חלקי | זה חצי קרדיט מכוון ("other label"). הבעיה האמיתית היא spot משותף |
| "תפריט שטוח של 43" (ui) | חלקי | מקובץ ב-optgroup. אין סינון לפי ערוץ ואין חיפוש |
| worksheet בלשונית נפרדת, קפיצת גלילה, טלפון, pill, popover, break-all, "1 days" (ui) | מאושר | |
| debrief מצטט ראיה שלא מוצגת (ui) | חלקי | CAPTCHA ו-u= ב-sso: מאושר (URL לא נגיש). x-bxp-owner: נדחה, מוצג בכלי URLs. bytes ב-voicemail: מאושר |
| כלי URLs לא מציג את קישור הטקסט (ui) | חלקי | ה-hover מראה אותו. הכלי מאחד URL כפול ומציג רק את המקום הראשון |
| כפילות "Branding..." ל-PHPMailer (ui) | מאושר | חסרה תווית מתאימה |
| קטגוריה "Newly Registered Domain(s)" לא עקבית (ui) | נדחה | שני מוצרים שונים (FortiGate, Zscaler). לוודא את השם המדויק של Zscaler |
| ה-ticket של Check Point מול "action Accept" (newcomer) | חלקי | התראה בלי חסימה אפשרית. לציין איזה blade התריע |
| אין מקור ל-sender ID האמיתי של Veltra (newcomer) | מאושר | |
| ergonomic קשה מדי ל-Beginner (newcomer) | מאושר | מועבר ל-I |
| ceo ו-wallet-activity קלים מדי (tier1) | ceo מאושר, wallet חלקי | tier2 חשב ש-wallet מתאים ל-I. ינוקה ויישאר |
| Thread-Index על Postfix (tier2) | נדחה | סביר עם לקוח Outlook מול SMTP. רצוי X-Mailer תואם |
| apex bounce domain ב-fintech (tier2, tier3) | חלקי | אפשרי אבל לא שכיח. לשקול את הדפוס הנפוץ: SPF עובר לדומיין של ה-ESP בלי alignment |
| כל השאר "Realism good" | | נשמר. רשימת "מה לשמור" של ה-specialist נכנסה לרשימת התיקונים כ-"do not undo" |

מקורות: [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html), [Let's Encrypt Gen Y](https://letsencrypt.org/2025/11/24/gen-y-hierarchy.html), [LE profile changes May 2026](https://community.letsencrypt.org/t/upcoming-let-s-encrypt-profile-changes-on-may-13-20th-and-27th/247049), [MS Learn anti-spam headers](https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo), [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html), [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617.html), [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html).
