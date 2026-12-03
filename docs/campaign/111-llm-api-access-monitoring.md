# תסריט חדר 111: LLM API Access Monitoring

**שם המבצע:** Operation Other Half
**רמה:** בינוני (ה-primers פתוחים)
**העולם:** Brightwater Health Tech (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): שני מוצרים למטופלים, Visit Notes ו-Triage Chat, וכלי פנימי בשם Code Assist, ששולחים אלפי קריאות למודל ביום דרך gateway אחד. המעבדות משתמשות באותו עולם אבל בנתונים אחרים מהמשימות הנבחנות.
**המנטור:** Imani Okafor, Platform Lead (הדמות מהקריאות). (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
השבוע דשבורד הקריאות הוכפל בן לילה, הופיעה קריאה ל-Bedrock שאף gateway לא ראה, ומישהו נגע בהגדרת לוגים. לכל קריאה למודל יש שתי רשומות: אחת ב-gateway ואחת ב-CloudTrail, ואף אחת מהן לא מספרת את כל הסיפור לבד. Imani צריכה אנליסט שיודע לחבר את שני החצאים של קריאה אחת.

## המכניקה הייחודית של החדר
- **Both Halves of One Call:** `trace` שעובר מקריאה אחת בטבלת הבקשות של ה-gateway, לטבלת הטוקנים (join על CorrelationId), ועד רשומת CloudTrail. בכל שלב יש מסיחים שחולקים שניים משלושת מפתחות הצימוד.
- **Requests per Application:** `hunt` ב-KQL שבונה join בין שתי טבלאות ה-gateway וקיבוץ לפי האפליקציה.
- **Who Switches Off the Record?:** `intercept` שבו אירועי שינוי לוגים נוחתים על מאגר הלוגים, והלומד חוסם את מה שמשאיר פחות תיעוד.

תמהיל המשחקים: hunt + intercept + rush (ייחודי), ובנוסף reader x2, trace, queue ו-sequence.

## העולם התלת-ממדי
אולם כרטיסים (`hall`) עם ליבת גלובוס וחמישה כרטיסים לפי התחנות. theme: `otherhalf`, scene: `facilityotherhalf`, layout: `facility`.

## סדר המשימות
r1, q1, la1, q2 | r2, la2, m1 | ac1 | r3, qf1, o1 | ac2, f1, q3

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | The Audit Record | r1, q1, la1, q2 | **Logged Out of the Box?** (rush), **Read One Audit Record** (reader) |
| 2 | The Gateway Row | r2, la2, m1 | **Both Halves of One Call** (trace) |
| 3 | Outside the Gateway | ac1 | **The Gateway Rule, Three Times** (queue, תרגול לפני ההחלטה) |
| 4 | How Much | r3, qf1, o1 | **Requests per Application** (hunt), **Count Calls, Not Records** (reader), **Who Switches Off the Record?** (intercept), **The Trail Rule, Step by Step** (sequence, לפני o1) |
| 5 (בוס) | The Switch | ac2, f1, q3 | ההחלטות הנבחנות |

**הפרדה מהשאלות הנבחנות:**
- **q1** (באיזה plane נמצא שינוי הגדרת לוג, והאם נרשם כברירת מחדל): **Logged Out of the Box?** מלמד את ההבחנה על S3, Lambda, DynamoDB, IAM, KMS ו-Secrets Manager. שונה: אין כרטיס של Bedrock בכלל.
- **la1** (איזה credential, איזה שדה מציין את המודל, מה אי אפשר לקרוא): **Read One Audit Record** מלמד את אותם שדות על קריאת GetSecretValue של role session (ASIA), עם responseElements ריק. שונה: שירות אחר, סוג מפתח הפוך (הנבחן הוא AKIA), ואין מודל.
- **q2** (האם קריאות Bedrock חסרות ב-trail של management בלבד): ה-primer וה-lesson של **Logged Out of the Box?** לא מזכירים את Bedrock בכלל. הכרטיסים של KMS Decrypt ו-GetSecretValue מלמדים שפעולת "שימוש" יכולה להיות management event. הקטגוריה של Bedrock מופיעה רק כנתון מתויג ב-fieldNote של **Read One Audit Record** ("Bedrock Converse / InvokeModel: eventCategory Management"), בלי שאלה ובלי ניסוח האפשרות הנכונה.
- **la2** (איזו אפליקציה, ועל מה מצמידים שתי רשומות): **Both Halves of One Call** מלמד ApimSubscriptionId. ה-primer וה-hints מנוסחים באופן מופשט ("כל עמודה מזהה חייבת להסכים בתוך חלון קצר"), והשיטה עצמה עוברת רק דרך השורות של s3 וה-why שלהן. שונה: Code Assist על Nova Pro ב-6 בנובמבר, בכיוון מה-gateway ל-CloudTrail, והמסיחים הם role אחר ומודל אחר.
- **m1** (התאמת שאלה לשדה): כל ששת השדות מופיעים כנתונים ב-trace, ב-reader וב-hunt, ואף מעבדה לא שואלת את ההתאמה.
- **ac1** (benign true positive עם כרטיס שינוי): **The Gateway Rule, Three Times** מלמד את שלוש התוויות. שונה: בדיקת smoke של ה-on-call אחרי השבתת gateway, שאושרה דרך Verify with IT ולא בכרטיס שינוי, ושתי ההתראות האחרות הן misfire של כלל (ListFoundationModels) ומפתח של קבלן שעזב.
- **qf1** (סכום טוקנים לפי אפליקציה): **Requests per Application** סופר בקשות gpt-4o לכל אפליקציה. שונה: count ולא sum, ואין שלב של ערך טוקן אחד לבקשה. ה-fieldNote מסביר רק למה (הודעה גדולה מתפצלת לכמה שורות עם אותו CorrelationId), בלי ה-pipeline.
- **o1** (סדר הטריאז'): **The Trail Rule, Step by Step** (sequence, ממש לפני o1) מתרגל את אותו היגיון, קודם כל מה שברשומה עצמה ורק אחר כך מערכות ואנשים אחרים, על כלל אחר: שינוי לוגים ב-trail של CloudTrail (PutEventSelectors). שונה: אין שלב של מודל, של stream-completion או של חיפוש בטבלאות ה-gateway, ויש חמישה שלבים ולא שישה.
- **ac2** (מחיקת הגדרת invocation logging בלי כרטיס): **Who Switches Off the Record?** מלמד את הדפוס על StopLogging, PutEventSelectors, PutBucketLifecycle ומחיקת diagnostic setting, כולל הסימן המכריע בנתונים: StopLogging בלי כרטיס ש"שום דבר לא הופעל מחדש בשעתיים שאחריו" מול StopLogging תחת CHG-4503 שה-StartLogging שלו הגיע שש דקות אחר כך. שונה: הפעולות של הגדרת הלוג של Bedrock לא מופיעות.
- **f1** (בחירת שורת gateway לרשומת CloudTrail): **Both Halves of One Call** מלמד את הצימוד בכיוון ההפוך (מה-gateway ל-CloudTrail), עם מסיחים אחרים.
- **q3** (ספירה כפולה של ConverseStream): **Count Calls, Not Records** מלמד לספור AwsApiCall ולקשור לפי parentRequestId. שונה: דקה אחת של קריאות ה-gateway ב-6 בנובמבר, והשאלה היא ספירה וקישור ולא הסבר. ה-fieldNote לא מתאר את תרחיש המעבר ל-streaming ואת ההכפלה.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "Two Records" | כניסה | תחנה 1 |
| Chapter 2: "The Same Call" | אחרי The Gateway Row | תחנה 3 |
| Chapter 3: "Twice as Many" | אחרי How Much | תחנה 5 |
| Finale: "The Other Half" | אחרי The Switch | סוף החדר |
