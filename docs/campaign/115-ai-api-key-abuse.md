# תסריט חדר 115: AI API Key Abuse

**שם המבצע:** Operation Open Tab
**רמה:** בינוני (ה-primers פתוחים)
**העולם:** Quillfeather Games (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): סטודיו משחקים קטן שהכותבים שלו בודקים אב-טיפוס שמבקש ממודל ב-Amazon Bedrock שורות דיאלוג ל-NPC, וכל קריאה נחתמת במפתח גישה של AWS. Tomas Lindqvist (מתכנת gameplay) מופיע כמו במשימות הנבחנות. המעבדות משתמשות באותו עולם אבל בנתונים אחרים: ריפוזיטורי שני, מפתחות של כלים אחרים בסטודיו, תאריכים וכתובות אחרים.
**המנטור:** Wren Halloway, Security Lead ב-Quillfeather (הקריאות לא נותנות שם לראש הצוות, אז הדמות הומצאה בתוך החברה; השם לא קיים בחדרים אחרים). (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
מפתח של אב-טיפוס הדיאלוג ישב שבועיים בהיסטוריה של ריפוזיטורי פרטי, עם התראת secret scanning בתור. ביום שהריפוזיטורי נפתח לציבור לקראת game jam, המפתח הפך ל"חשבון פתוח": כל מי שהעתיק אותו מזמין על חשבון הסטודיו. הלוגים מספרים את כל הסיפור אם קוראים אותם לפי הסדר: איפה זה דלף, אילו קריאות המפתח חתם, כמה מהר החשבון גדל, ובאיזה סדר סוגרים. המשימה מ-Wren: אנליסט שיודע ללכת אחרי מפתח אחד מהדליפה ועד הקריאה האחרונה.

## המכניקה הייחודית של החדר
- **ללכת אחרי מפתח שדלף דרך הלוגים**, בארבעה שלבים שכל אחד מקבל מעבדה משלו: איפה דלף (יומן הביקורת של GitHub והתראת secret scanning), אילו קריאות חתם (חבילת החוקים והציד לפי מפתח), איך החשבון גדל (גיליון הטוקנים והמחיר), וסדר הבלימה (pathway).
- **Arm the Bedrock Rule Pack:** `defuse` שבו כל מודול הוא מצב אמיתי מהלוגים (AccessDenied, מלכודת Converse, מחיקת הגדרת הלוג, entitlement מאושר, קריאות קטלוג) וחותכים את החוט שהוא הקריאה הנכונה של המצב.
- **One Row per Key, Not per User:** `hunt` ב-KQL על טבלת AWSCloudTrail: כל פעולות ההפעלה, רק AwsApiCall, וקיבוץ לפי מפתח וכתובת.
- **Close the Tab in Order:** `pathway` של סדר הבלימה על מפתח אחר: Inactive, מפתח חדש, העברה ואימות, מחיקה, צמצום הרשאות, תקרה.

תמהיל המשחקים: defuse + hunt + pathway (ייחודי), ובנוסף reader, anatomy, worksheet ו-queue.

## העולם התלת-ממדי
אולם כרטיסים (`hall`) עם ליבת שרשרת (המפתח שעובר ממקום למקום) וחמישה כרטיסים לפי התחנות. theme: `opentab`, scene: `facilityopentab`, layout: `facility`.

## סדר המשימות
r1, q1, la1, q2 | r2, la2, m1 | ac1, o1 | r3 | ac2, f1, q3

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | The Leak | r1, q1, la1, q2 | **The Trail of a Second Repository** (reader), **Anatomy of a Secret Scanning Alert** (anatomy) |
| 2 | The Quiet Checks | r2, la2, m1 | **Arm the Bedrock Rule Pack** (defuse), **One Row per Key, Not per User** (hunt) |
| 3 | Nobody Ordered | ac1, o1 | ההחלטות הנבחנות |
| 4 | Scope by Key | r3 | **How the Bill Grows** (worksheet), **Close the Tab in Order** (pathway) |
| 5 (בוס) | Close the Tab | ac2, f1, q3 | **Three Spikes, Three Answers** (queue, תרגול לפני ההחלטה) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (מה אומרת הקידומת AKIA): ב-**Anatomy of a Secret Scanning Alert** הקידומת מוצגת כערך עם תווית והסבר, ובפרימר שתי הקידומות כנתון. אף מעבדה לא שואלת אותה. שונה: מפתח אחר (AKIAQF7SHDRB8EXAMPLE) בריפוזיטורי אחר.
- **la1** (מה משנה repo.access, ולמה validity active דחוף): **The Trail of a Second Repository** מלמד לקרוא repo.access עם previous_visibility, ו-**Anatomy** מלמד state מול validity. שונה: הריפוזיטורי shader-snippets, 6 בנובמבר, נפתח ונסגר שוב באותו ערב, וההתראה שם inactive ולא active.
- **q2** (מחיקת הקובץ לא מספיקה): ה-note של locations ב-**Anatomy** מציג כנתון שהקומיט הישן נשאר בהיסטוריה אחרי שקומיט מאוחר מחק את הקובץ. לא נשאל. שונה: tools/bake/config.ini, לא tools/loadtest/.env.
- **la2** (משמעות ValidationException, אילו שדות שונים, על מה מחפשים): ה-primer של **Arm the Bedrock Rule Pack** מלמד את קודי השגיאה, והמודול של AccessDeniedException מלמד שחתימה תקפה מוכיחה מפתח עובד. **One Row per Key** מלמד כתובת, Region ו-user agent מול הבסיס של הסטודיו, וקיבוץ לפי מפתח. מודול m6 מציג שתי שגיאות ValidationException על פרמטר temperature ב-nova-lite, אחת באג של האפליקציה אחרי deploy ואחת probe ממפתח אחר וכתובת זרה, והלומד מבדיל לפי מי ומאיפה. שונה: פרמטר אחר, מודל אחר, Converse ולא InvokeModel, ומפתחות של svc-art-tools, svc-build-cache ו-svc-qa-bot ב-10 בנובמבר.
- **m1** (התאמת שם אירוע למשמעות): כל חמשת השמות מופיעים כנתונים במודולים וב-hunt. אף מעבדה לא שואלת את ההתאמה, והניסוח שונה.
- **ac1** (PutFoundationModelEntitlement בלי כרטיס): מודול m4 ב-defuse מלמד שאותו אירוע נשפט לפי מי ומאיפה. שונה: role של אדמין, מהסטודיו, ב-eu-west-1, עם כרטיס QF-2275, והתשובה שם היא סגירה.
- **o1** (סדר השלבים): אין מעבדה ששואלת את הסדר. ה-primer של ה-defuse מציג את סדר הדפוס כנתון כללי, בלי אירועי המקרה.
- **ac2** (ספייק מאושר, benign true positive): **Three Spikes, Three Answers** מלמד את שלוש התוויות. שונה: batch תרגום לילי של loc-batch-runner מחוות הבנייה (198.51.100.20) עם QF-2310, אותו role מכתובת זרה (escalate), וחוק שספר רשומות סיום stream כקריאות (false positive). רשומת AwsServiceEvent מוסברת ב-**How the Bill Grows**.
- **f1** (pivot על מזהה המפתח): השורה האחרונה ב-**One Row per Key** מלמדת לקבץ לפי מפתח ולא לפי משתמש. שונה: svc-qa-bot ושני מפתחות שלו, כתובות 203.0.113.140/.141, לא svc-npc-dialogue ו-198.51.100.44/.61.
- **q3** (למה Inactive לפני מחיקה): **Close the Tab in Order** מלמד את סדר הבלימה; המלכודת של "Delete the key now" מסבירה דרך תור הרינדור של הקולות שנופל, ומגבלת שני המפתחות למשתמש מופיעה כנתון. ההסבר של q3 (הפיכות) לא מנוסח במעבדה. שונה: מפתח Amazon Polly של svc-voice-lines שנמצא בפוסט בפורום מודינג.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "An Open Tab" | כניסה | תחנה 1 |
| Chapter 2: "Calls Built to Fail" | אחרי The Quiet Checks | תחנה 3 |
| Chapter 3: "The Meter Runs" | אחרי Scope by Key | תחנה 5 |
| Finale: "Tab Closed" | אחרי Close the Tab | סוף החדר |
