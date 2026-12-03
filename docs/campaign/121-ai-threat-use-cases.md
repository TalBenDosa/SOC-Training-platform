# תסריט חדר 121: Building Use Cases for AI Threats

**שם המבצע:** Operation Four Links
**רמה:** מתקדם (ה-primers מקופלים, `fold: true`)
**העולם:** Vantor Energy (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): חברת חשמל אזורית עם Microsoft 365 Copilot לעובדי המשרד, GridAssist שמסכם דוחות תקלות דרך Amazon Bedrock, והסוכן FieldDesk שפותח הזמנות עבודה. המעבדות משתמשות באותו עולם אבל במערכות, אנשים, זמנים וערכים אחרים (Tariff Writer, Billing Helper, ה-knowledge base של FieldDesk, Sanne Kok, Femke Aalders, Pieter Vos).
**המנטור:** Kasia Lindqvist, Detection Engineer (הדמות מהקריאות). (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
הדירקטוריון של Vantor ביקש מה-SOC מפת דרכים לזיהוי איומי AI. רשימה של שמות טכניקות מ-MITRE ATLAS היא לא מפה. כל איום צריך להפוך לשרשרת: מה התוקף עושה, איזה לוג מראה את זה, איזה סימן מבדיל את זה משימוש רגיל, ומה האנליסט עושה. Kasia בונה את השרשראות, בודקת אילו חוליות קיימות היום, מדרגת את המערכות, כותבת את כרטיס ה-use case ואז בודקת אותו מול ההתראות הראשונות.

## המכניקה הייחודית של החדר
- **Walk the Four Links:** `pathway` שבו הלומד הולך על שרשרת אחת מהאיום ועד הצעד הראשון של האנליסט (observable, data source, logic, response), כשבכל עמודה יש חוליות שנראות טוב ושוברות את השרשרת.
- **Words on the Card:** `codebreak` עם המילים שכל כרטיס מדבר בהן (החוליה השנייה, קידומת ATLAS, פונקציות NIST AI RMF, T1496).
- **Hold the Card:** `duel` שבו "Production" מטיל בעיות על כרטיס חדש, והלומד עונה בשדה הכרטיס הנכון.

תמהיל המשחקים: codebreak + duel + pathway (ייחודי), ובנוסף sort x2, reader, worksheet, queue ו-trace.

## העולם התלת-ממדי
אולם כרטיסים (`hall`) עם ליבת שרשרת וחמישה כרטיסים לפי התחנות. theme: `fourlinks`, scene: `facilityfourlinks`, layout: `facility`.

## סדר המשימות
r1, q1, m1 | r2, q2, la1, q3 | f1 | r3, o1, ac1 | ac2, q4

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | The Four Links | r1, q1, m1 | **Walk the Four Links** (pathway), **Where Does the Chain Break?** (sort), **Words on the Card** (codebreak) |
| 2 | The Coverage Matrix | r2, q2, la1, q3 | **Logged Today, or Switched On First?** (sort), **Read a Copilot Record** (reader) |
| 3 | The Backlog | f1 | **Score Five Inventory Rows** (worksheet, תרגול לפני הדגל) |
| 4 | The Card and Its Life | r3, o1, ac1 | **Hold the Card** (duel), **Three Cards, Three Verdicts** (queue, תרגול לפני ההחלטה) |
| 5 (בוס) | The First Alerts | ac2, q4 | **Call or Completion?** (trace, תרגול לפני ההחלטה) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (איום ו-observable בלי היסטוריית שינויים: מה נכנס למפה): **Where Does the Chain Break?** ממיין פריטים לפי החוליה שבה השרשרת נשברת. שונה: קריאות מ-bucket של ארכיון התעריפים (לא של FieldDesk), API של הזמנות עבודה, מחיקת guardrail ומפות תקלות ציבוריות; אין הרעלת מסמכים, והמונח "logging request" לא מופיע כתווית או ככלל.
- **m1** (התאמת טכניקת ATLAS למקור נתונים): **Walk the Four Links** מלמד את ההליכה מאיום למקור על Retrieve ישיר מה-knowledge base. שונה: אף אחד מחמשת הזוגות של m1 לא מופיע.
- **q2** (InvokeAgent הוא data event): **Logged Today, or Switched On First?** מלמד את ההבחנה על Retrieve, RetrieveAndGenerate, CreateKnowledgeBase, InvokeModelWithResponseStream ו-GetObject על ארכיון התעריפים. שונה: InvokeAgent, Converse ו-InvokeModel לא ממוינים.
- **la1** (מה רשומת Copilot יכולה לשאת, למה אין טקסט, איזו העשרה): **Read a Copilot Record** קורא רשומה מ-Word של ראש צוות שירות לקוחות עם שלושה קבצים. שונה: אף מטרה לא שואלת על טקסט הפרומפט או על טבלת התוויות; שורת Messages מופיעה רק כנתון.
- **q3** (תא התוכן של GridAssist): פריט במיון מראה כנתון שטקסט הפרומפט נשמר רק ב-invocation logging, על Tariff Writer. שונה: מערכת אחרת, בלי מטריצה ובלי תא.
- **f1** (איזה use case נבנה ראשון): **Score Five Inventory Rows** מנקד חמש מערכות אחרות (INV-11 עד INV-15), והכלל מופיע כפתק על הקיר בכותרת הטבלה. שונה: אף שאלה לא מבקשת את המזהה שנבנה ראשון.
- **o1** (סדר מחזור החיים): הדוגמה ב-primer של **Hold the Card** מציגה כנתון את ההיסטוריה של כרטיס מייל אחר בסדר שבו נבנה. אף מעבדה לא שואלת את הסדר.
- **ac1** (מחיקת הגדרת invocation logging, true positive): **Three Cards, Three Verdicts** מלמד את שלוש ההכרעות. שונה: ה-true positive הוא UpdateDataSource של role מוכר מכתובת מוכרת בלי ריצת pipeline, ולא שינוי לוגים של IAM user לא מוכר מבחוץ.
- **ac2** (ספירה כפולה של ConverseStream, false positive): **Call or Completion?** מלמד AwsApiCall מול AwsServiceEvent ו-parentRequestId על Tariff Writer עם InvokeModelWithResponseStream. שונה: אין התראת סף ואין הכפלה בין לילה.
- **q4** (התראות בדיקת validation הן benign true positive): ה-benign בתור הוא עדכון עם כרטיס שינוי, וב-duel ה-validation הוא שדה בכרטיס. שונה: אין התראות בדיקה, ואין קלפים של העלאת סף או כיבוי.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "A List Is Not a Map" | כניסה | תחנה 1 |
| Chapter 2: "What We Can See" | אחרי The Coverage Matrix | תחנה 3 |
| Chapter 3: "The Card Goes Live" | אחרי The Card and Its Life | תחנה 5 |
| Finale: "Four Links Hold" | אחרי The First Alerts | סוף החדר |
