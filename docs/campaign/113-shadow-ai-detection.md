# תסריט חדר 113: Shadow AI Detection

**שם המבצע:** Operation Off the Books
**רמה:** בינוני (ה-primers פתוחים)
**העולם:** Northwick Logistics (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): חברת הובלות לקמעונאים בצפון אנגליה, בלי מדיניות AI כתובה, עם כלי AI מאושר אחד בלבד (Loadwise Assist) לקבוצת פיילוט בשירות הלקוחות. המעבדות משתמשות באותו עולם אבל באנשים, באתרים ובערכים אחרים מהמשימות הנבחנות.
**המנטור:** Lennox Tolliver, IT Security Lead ב-Northwick. הקריאות לא נותנות שם לדמות מובילה, ולכן הדמות נוצרה בתוך החברה ונבדק שהשם הפרטי ושם המשפחה לא בשימוש בשום חדר אחר. (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
ל-Northwick אין שורה אחת כתובה על AI. IT אישרה כלי אחד לקבוצה אחת, אבל דוח ה-gateway בקטגוריה AI and ML Applications מראה הרבה יותר: חלק גלישה, חלק קבצים שיוצאים מהבניין, וחלק כלים שבכלל לא עוברים דרך ה-gateway (אפליקציות שולחניות, תוספים לדפדפן, אפליקציות שחוברו לחשבון העבודה). Lennox רוצה שכל כלי יימצא, יקבל שם ויקבל החלטה עד יום שישי.

## המכניקה הייחודית של החדר
- **ציד Shadow AI בשורות של secure web gateway:** כל שורה נקראת באותו סדר: מי, לאן, באיזה כיוון, ומה ה-gateway עשה. מאושר מול לא מאושר, העלאה מול גלישה.
- **Upload or Visit?:** `intercept` שבו שורות Zscaler נופלות לעבר הנתונים של Northwick, והלומד פותח finding רק כשמידע יצא לאן שהאישור לא מכסה.
- **Who Owns the Name?:** `codebreak` שבו מפענחים את ה-registered domain של שמות מלוג ה-resolver.
- **Two Versions of the Watch Rule:** `spotdiff` בין כלל Sigma מאושר לגרסה מקוצרת שהופכת להתאמת substring.

תמהיל המשחקים: codebreak + intercept + spotdiff (ייחודי), ובנוסף reader x2, queue, trace, inspect, worksheet ו-sort x2.

## העולם התלת-ממדי
אולם כרטיסים (`hall`) עם ליבת globe וחמישה כרטיסים לפי התחנות. theme: `offthebooks`, scene: `facilityoffthebooks`, layout: `facility`.

## סדר המשימות
r1, q1, la1 | ac1 | r2, la2, q2, m1 | ac2 | r3, o1, q3, f1

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | The Gateway Row | r1, q1, la1 | **Read One Gateway Row** (reader), **Upload or Visit?** (intercept) |
| 2 | The Pilot Group | ac1 | **One Rule, Three Alerts** (queue, תרגול לפני ההחלטה) |
| 3 | Beyond the Gateway | r2, la2, q2, m1 | **One Tool, Four Surfaces** (trace), **Read a Consent Record** (reader), **Cut Off a Connected App** (sort), **The Header the Gateway Adds** (inspect) |
| 4 | Wide but Shallow | ac2 | **Who Owns the Name?** (codebreak), **Two Versions of the Watch Rule** (spotdiff) |
| 5 (בוס) | The Register | r3, o1, q3, f1 | **Who Received the Most?** (worksheet), **Sanction, Limit or Block** (sort) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (איזו מארבע שורות היא shadow use): **Upload or Visit?** מלמד visit, shadow use ושימוש שהאישור לא מכסה. שונה: אתרים אחרים (tidyprompt, lingoport, sheetsage, voxnote, promptdigest), ערכים אחרים, והכרטיס של הכלי המאושר הוא משתמש מחוץ לקבוצת הפיילוט ולא חבר פיילוט.
- **la1** (מה המכשיר עשה ולמה השורה דחופה): **Read One Gateway Row** מלמד את סדר הקריאה ואת ההבדל בין requestsize ל-responsesize על שורת GET של הורדה מ-Procurement. שונה: כיוון הפוך (הורדה ולא העלאה), מחלקה אחרת, אתר אחר. העדיפות של HR, Finance ו-Legal מופיעה ב-primer וב-why של ה-intercept.
- **ac1** (benign true positive של חבר פיילוט בכלי המאושר): **One Rule, Three Alerts** מלמד את שלוש התוויות. שונה: ההתראה השפירה היא העלאת בדיקה של צוות האבטחה במסגרת סקירת ספק (SEC-0412) שאושרה דרך Verify with IT, ההתראה השגויה היא כלל שנכתב על transactionsize, והשלישית היא העלאה של Legal למתרגם לא מאושר.
- **la2** (consent של משתמש יחיד עם Mail.Read ו-Files.Read.All, והצעד הראשון): **Read a Consent Record** מלמד את קריאת הרשומה על consent של אדמין (AllPrincipals) לכלי המאושר עם Sites.Read.All. שונה: סוג consent הפוך, אפליקציה אחרת, scopes אחרים. הצעד הראשון נלמד ב-**Cut Off a Connected App** על grant לכל הארגון לאפליקציה אחרת (Fleet Brief AI): מה מפסיק גישה ומשאיר אותה מופסקת, מה רק עוצר לעכשיו ומה לא נוגע. ארבע האפשרויות של השאלה לא מופיעות יחד, ואין שם חסימה ב-gateway או איפוס סיסמה.
- **q2** (איך מגבילים לחשבון החברה בלבד): **The Header the Gateway Adds** מראה header שה-gateway מוסיף ואת הצורך ב-TLS inspection על בקשת התחברות ל-Google, לא על כלי AI מאושר, ולא שואל את השאלה.
- **m1** (התאמת שאלה ללוג): **One Tool, Four Surfaces** עוקב אחרי כלי אחד (VoxNote) בארבעה לוגים, והשאלות בכל שלב הן על הנתונים עצמם (איזה שם שייך ל-voxnote.example, איזה תוסף מחזיק גישה לכל האתרים), לא על איזה לוג עונה על איזו שאלה. גם ה-primer מתאר מה יש בכל שורה ולא את השאלות של המשימה.
- **ac2** (כלל DNS עם substring שירה על פורטל של חברת הובלה): **Who Owns the Name?** מלמד registered domain על שמות אחרים, ו-**Two Versions of the Watch Rule** מלמד איך contains על מקטעים גורם לירי שגוי. שונה: המחרוזות, הדומיינים והמכשירים של המשימה הנבחנת לא מופיעים.
- **r3 / o1** (סדר תהליך המלאי): אין מעבדה ששואלת את הסדר. המחזור המלא מופיע כנתון ב-fieldNote של ה-worksheet, על תוכנית אחרת (ניקוי אפליקציות שיתוף קבצים ב-2025). ה-worksheet מתרגל את שלב ה-attribute וה-sort את שלב ה-decide.
- **q3** (חסימה עם חלופה לצוות שהסתמך על הכלי): **Sanction, Limit or Block** מלמד את שלוש ההחלטות על כלים אחרים (Lingoport, SheetSage, VoxNote ועוד). שונה: אין בו צוות שהסתמך על כלי לאורך זמן עם חלופת AI מאושרת; SheetSage נוסה פעמיים בלבד והחלופה היא ספריית תבניות וקורס, ואין אזכור של משמעת או של המתנה למדיניות.
- **f1** (המארח הלא מאושר שקיבל הכי הרבה מידע בשבוע): **Who Received the Most?** מלמד לדרג לפי סכום requestsize, להוציא את הכלי המאושר ולהתעלם מ-responsesize, על סיכום של אוקטובר עם מארחים וערכים אחרים.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "Off the Books" | כניסה | תחנה 1 |
| Chapter 2: "Where the Gateway Cannot See" | אחרי The Pilot Group | תחנה 3 |
| Chapter 3: "Letters, Not Owners" | אחרי Wide but Shallow | תחנה 5 |
| Finale: "Every Tool Gets an Entry" | אחרי The Register | סוף החדר |
