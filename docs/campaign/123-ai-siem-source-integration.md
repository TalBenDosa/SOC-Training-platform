# תסריט חדר 123: AI Sources in the SIEM

**שם המבצע:** Operation Common Key
**רמה:** מתקדם (ה-primers מקופלים, `fold: true`)
**העולם:** Garrowby Media (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): הוצאה לאור עם חדר חדשות, אולפן פודקאסטים וצוות פרסום, וחמישה פידים של AI שנכנסים ל-Microsoft Sentinel. המעבדות משתמשות באותו עולם אבל בנתונים אחרים: אולפן הפודקאסטים (Kasper Arendse, ה-role gm-podcast-transcriber), חשבון הבדיקה soc-test01, ו-OfficeActivity כמערכת שלישית.
**המנטור:** Ines Carvalho, SOC Lead (הדמות מהקריאות). (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
ב-Garrowby יש חמישה פידים של AI ב-SIEM, וכל אחד מהם קורא לאדם, לזמן ולבקשה בשם אחר. אף כלל לא מצליח לעקוב אחרי עיתונאי אחד מ-prompt במקור אחד לפעולה במקור אחר. Ines צריכה אנליסט שימפה איך כל פיד מגיע, ימצא את המפתח המשותף, ידאג שהפידים חיים, ויזהה מי נוגע במתג הלוגים.

## המכניקה הייחודית של החדר
- **From a Prompt to a Download:** `pathway` שבו הלומד קופץ משדה לשדה, מ-prompt ב-CopilotActivity להורדת קובץ ב-OfficeActivity: מפתח אדם (ActorName ל-UserId), עיצוב לצורה אחת (tolower), וחלון זמן רחב מהעיכוב של הפיד האיטי. מלכודות: AppIdentity (workload), כתובת משותפת של האולפן, השוואה כפי שנכתב, ושנייה זהה.
- **Keep the Collector from Losing Records:** `defuse` על הגדרות ה-pull job: גבול עליון אחורה בזמן, חלונות רציפים, מעבר על כל הדפים, dedup לפי id, ו-actor.user_id כמפתח יציב.
- **On Record Already, or Needs a Switch?:** `rush` על רשומות שקיימות כברירת מחדל מול רשומות שדורשות מתג במקור (כולל הגדרות אזוריות).

תמהיל המשחקים: defuse + pathway + rush (ייחודי), ובנוסף reader x2, worksheet x2, sort ו-queue.

## העולם התלת-ממדי
אולם כרטיסים (`hall`) עם ליבת קשר (`knot`) וחמישה כרטיסים לפי התחנות. theme: `commonkey`, scene: `facilitycommonkey`, layout: `facility`.

## סדר המשימות
r1, q1, q2 | r2, m1 | la1, la2, f1 | r3 | ac1, ac2, o1, q3

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | Five Roads In | r1, q1, q2 | **On Record Already, or Needs a Switch?** (rush), **Keep the Collector from Losing Records** (defuse) |
| 2 | Keys, Names and Clocks | r2, m1 | **From a Prompt to a Download** (pathway), **Read One Invocation Record** (reader), **Five Clocks, One Test** (worksheet) |
| 3 | Two Records, One Call | la1, la2, f1 | **Calls, Completions and Catalogue Reads** (reader, תרגול לפני la1) |
| 4 | What to Keep | r3 | **Which Plan for Which Table?** (sort), **The Freshness Board** (worksheet) |
| 5 (בוס) | The Logging Switch | ac1, ac2, o1, q3 | **Three Changes to the Gateway's Logging** (queue, תרגול לפני ההחלטות) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (אין רשומות invocation מ-Region חדש): ה-rush מלמד "נרשם כברירת מחדל מול צריך מתג" ו"מתג אזורי" על CloudTrail Event history, S3, Lambda, AWS Config, Entra, Key Vault, Activity log, ה-gateway ו-Purview. שונה: אין אף כרטיס של Bedrock, ואף כרטיס לא פוסל אפשרות של השאלה.
- **q2** (פעילות שנוספה לאינדקס אחרי סגירת החלון): ה-defuse מלמד את הגדרות ה-pull job על קונפיגורציה בלבד. שונה: אין ציר זמן, אין חלון של 15 דקות ואין זמני אינדוקס.
- **m1** (התאמת פיד לדרך ולמפתח): עמודת "Arrives by" ב-**Five Clocks, One Test** מציגה את דרך ההגעה של כל פיד כנתון עם תווית, ומפתחות ActorName, requestMetadata, CorrelationId ו-actor.user_id מופיעים כנתונים ב-pathway, ב-reader, ב-primer וב-defuse. אף מעבדה לא שואלת את ההתאמה.
- **la1** (מי ביצע את הקריאה, איפה הטקסט, איך סופרים): **Read One Invocation Record** מלמד קריאת ARN של assumed-role ואת מיקום הגוף ב-input; **Calls, Completions and Catalogue Reads** מראה requestParameters שמכיל רק modelId, ומלמד לספור התחלות של קריאות invocation ולהבדיל session של אדם מזה של אפליקציה. שונה: gm-podcast-transcriber, Converse ו-Nova Lite ב-11 בנובמבר, ולא ה-summariser ב-17 בנובמבר.
- **la2** (מפתח אדם, אותיות קטנות/גדולות, מפתח workload ל-CloudTrail): ה-reader מראה רשומה שבה requestMetadata לא כולל אדם; ה-pathway מלמד עיצוב שם לצורה אחת בין Copilot ל-OfficeActivity. שונה: זוג המפתחות של workload בין הרשומה ל-CloudTrail לא מוזכר באף מעבדה.
- **f1** (הצ'אט של אותו אדם, מאותה כתובת, בתוך עשר דקות): ה-pathway מלמד מפתח אדם + כתובת כאישור בלבד + חלון זמן, על prompt והורדת קובץ של Kasper Arendse. שונה: לא טבלת Claude, לא Pia Okafor, ואין רשימת צ'אטים לבחירה.
- **ac1** (מחיקת invocation logging בלי כרטיס, בלילה, מזהה זר): ה-queue מלמד את ארבע השאלות על diagnostic setting של ה-gateway. שונה: ההתראה שמסלימים היא כיבוי קטגוריה (write ולא delete) עם כרטיס שמכסה משאב אחר; אין משתמש pipeline ואין קריאות Converse.
- **ac2** (שינוי עם כרטיס, מהנדס בשם, הלוגים חוזרים): ה-queue מלמד benign true positive על remediation של Azure Policy בלי פער בכלל, ו-false positive על כלל שתפס storage account. שונה: אין מחיקה והגדרה מחדש של מהנדס עם כרטיס ופער של דקות.
- **o1** (סדר ה-runbook לפיד חדש): ה-fieldNote של **The Freshness Board** מציג כנתון את רשומת ה-onboarding של פיד ה-gateway, שלב אחר שלב. אף מעבדה לא שואלת את הסדר.
- **q3** (העברת טבלת invocation ל-Auxiliary כשכללים קוראים ממנה): ה-sort ממיין טבלאות אחרות לפי שימוש, וה-primer שלו מציג את טבלת ה-plans כנתון כפי ש-Microsoft מתעדת. שונה: טבלת ה-invocation לא מופיעה.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "Five Feeds" | כניסה | תחנה 1 |
| Chapter 2: "Same Person, Five Spellings" | אחרי Keys, Names and Clocks | תחנה 3 |
| Chapter 3: "A Quiet Table" | אחרי What to Keep | תחנה 5 |
| Finale: "The Common Key" | אחרי The Logging Switch | סוף החדר |
