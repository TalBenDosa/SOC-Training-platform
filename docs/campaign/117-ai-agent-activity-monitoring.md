# תסריט חדר 117: AI Agent Activity Monitoring

**שם המבצע:** Operation Rebooked
**רמה:** מתקדם (ה-primers מקופלים, `fold: true`)
**העולם:** Ostrava Travel (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): חברת נסיעות שהסוכן שלה, trip-rebooker, מזמין מחדש לקוחות שהטיסה שלהם בוטלה. האפליקציה tripdesk-api כותבת spans בפורמט OpenTelemetry, והסוכן מתארח ב-Amazon Bedrock Agents ונרשם ב-CloudTrail. המעבדות משתמשות באותו עולם אבל בנתונים אחרים מהמשימות הנבחנות.
**המנטור:** Milena Dvorak, SOC Lead (הדמות מהקריאות), לצד Tomas Hruby, Platform Engineer. (בטקסטים במעבדות אין לשון זכר או נקבה למנטור.)

## סיפור הרקע
החודש הסוכן עשה דברים שאף אחד לא ביקש: כלי שהוא אף פעם לא השתמש בו, ריצות שחוזרות על עצמן, וקריאות באמצע הלילה. אף אדם לא מקליד את הצעדים שלו: המודל מתכנן, כלי פועל, התוצאה חוזרת למודל, והלולאה רצה עד שהמשימה נגמרת. Milena צריכה אנליסט שיודע לקרוא ריצה צעד אחר צעד ולהבדיל בין התוכנית של הסוכן עצמו לבין סטייה שנכנסה דרך מידע שהוא קרא.

## המכניקה הייחודית של החדר
- **Where Did the Credit Come From?:** `pathway` שהולך אחורה בריצה אחת ששוחזרה ב-staging עם content capture: מקריאת הכלי issue_travel_credit שאף אחד לא ביקש, לקריאת המודל שתכננה אותה, לתוצאת get_booking שהכניסה טקסט לריצה, ועד תיבת הבקשות המיוחדות בטופס האינטרנט שבה הטקסט הוקלד. המלכודות הן הבקשה של הלקוחה, ההוראות של הסוכן והצעדים שהם חלק מהתוכנית.
- **Set the Loop Rule:** `tune` עם שני חוגים, מספר ה-tool spans ב-trace ומספר ההצלחות של אותו כלי, כך שהכלל תופס ריצות שחוזרות על עצמן ושותק על retries.
- **Whose Runs Left No Trace?:** `deduce` שמצליב CloudTrail מול ה-trace store כדי לזהות את מי שמפעיל את הסוכן מחוץ לאפליקציה.

תמהיל המשחקים: deduce + pathway + tune (ייחודי), ובנוסף reader x2, sequence, sort ו-queue.

## העולם התלת-ממדי
אולם כרטיסים (`hall`) עם ליבת קשר וארבעה כרטיסים לפי התחנות. theme: `rebooked`, scene: `facilityrebooked`, layout: `facility`.

## סדר המשימות
r1, q1, la1, ord1 | r2, q2, la2, m1 | r3, ac1 | ac2, f1, q3

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | The Run | r1, q1, la1, ord1 | **Where Did the Credit Come From?** (pathway), **Read a Span That Failed** (reader), **Draw the Tree, Retry Included** (sequence, תרגול לפני ord1) |
| 2 | The Platform Record | r2, q2, la2, m1 | **Read One Run of the Agent** (reader), **Waiting or Live?** (sort) |
| 3 | The New Tool | r3, ac1 | **Set the Loop Rule** (tune), **The New-Tool Rule, Three Times** (queue, תרגול לפני ac1) |
| 4 (בוס) | The Night Runs | ac2, f1, q3 | **Whose Runs Left No Trace?** (deduce, תרגול לפני ac2), ואחריו ההחלטות הנבחנות |

**הפרדה מהשאלות הנבחנות:**
- **q1** (מה הוא span עם parent_id ריק): **Draw the Tree, Retry Included** מציג span עם parent_id ריק כנתון בשורה, וה-doneNote מתאר אותו כשורש. שונה: trace אחר (5c0e..., 6 בנובמבר) עם שבעה spans ו-retry, והמעבדה לא שואלת את השאלה.
- **la1** (על מה מסננים, למה אין ארגומנטים, מה אומר Unset): **Read a Span That Failed** מלמד לקרוא span של search_flights שנכשל (status Error, error.type timeout), סוג הצעד וזמן הסיום. שונה: כלי אחר, ריצה אחרת, סטטוס הפוך. ה-trace_id, ה-NO_CONTENT וה-Unset מופיעים כנתונים (ה-trace ב-sequence, ה-capture ב-pathway וב-fieldNote שלו, Unset בשורות ה-sequence), ולא נשאלים.
- **ord1** (סידור שישה spans של ריצה נקייה): **Draw the Tree, Retry Included** מראה את השיטה על ריצה אחרת עם retry, שבעה spans וזמנים אחרים.
- **q2** (למה אין InvokeAgent באביב שעבר): **Read One Run of the Agent** מציג בכותרת ה-trail שה-data event selector ל-AWS::Bedrock::AgentAlias נוסף ב-2 באוקטובר, וה-note של eventCategory מסביר שהרשומה קיימת בגלל ה-selector. זה נתון בדרך אגב, לא שאלה.
- **la2** (מי שינה, והאם שינוי ב-DRAFT משנה את הייצור): **Read One Run of the Agent** מלמד לקרוא session name ו-alias על ריצה רגילה של tripdesk-api. **Waiting or Live?** ממיין פעולות לפי השפעה (draft, version, הזזת alias). שונה: UpdateAgentActionGroup לא מופיע בכלל, והשאלה לא נשאלת בניסוח שלה.
- **m1** (התאמת שאלה לשדה): ששת השדות מופיעים כנתונים ב-reader, ב-sequence וב-deduce, ואף מעבדה לא שואלת את ההתאמה (המטרות של ה-readers נבחרו כך שלא יחזרו על השאלות של m1).
- **ac1** (benign true positive של כלי חדש עם change record): **The New-Tool Rule, Three Times** מלמד את שלוש התוויות. שונה: ה-benign הוא כלי נדיר (request_refund) שהלקוחה ביקשה, מאושר דרך Verify ולא דרך change record; שתי ההתראות האחרות הן שינוי שם attribute אחרי שדרוג ספרייה (false positive) וכלי שהופעל בגלל טקסט בהערת הזמנה (true positive).
- **ac2** (הפעלה מחוץ למשימה, בלי spans): **Whose Runs Left No Trace?** מלמד את הסימן המכריע, ריצה ב-CloudTrail בלי spans, על לילה אחר (8 בנובמבר). שונה: ה-role וה-session name הם של האפליקציה עצמה, דרך ה-alias של הייצור, מכתובת חיצונית, בלי שינוי draft. ב-ac2 זה ה-role של ה-deploy, session אחר, ה-test alias ושינוי action group.
- **f1** (איזה trace הוא לולאה ולא retries): **Set the Loop Rule** מלמד להבדיל בין timeouts לבין הצלחות חוזרות של אותו כלי, על traces מ-10 בנובמבר עם כלים ומספרים אחרים.
- **q3** (איך עוצרים כל ריצה דרך alias): ה-fieldNote של **Whose Runs Left No Trace?** מציג כנתון בסיפור שתי קריאות UpdateAgentAlias של ה-on-call עם REJECT_INVOCATIONS ו-ACCEPT_INVOCATIONS. אף מעבדה לא שואלת את זה.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "Nobody Asked" | כניסה | תחנה 1 |
| Chapter 2: "Two Records" | אחרי The Run | תחנה 2 |
| Chapter 3: "Something New" | אחרי The Platform Record | תחנה 3 |
| Finale: "Rebooked" | אחרי The Night Runs | סוף החדר |
