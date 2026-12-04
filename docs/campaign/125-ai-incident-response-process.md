# תסריט חדר 125: AI Incident Response Process

**שם המבצע:** Operation First Page
**רמה:** מתקדם (ה-primers מקופלים, `fold: true`)
**העולם:** Solvane Airlines (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות). במשימות הנבחנות מופיעים Skydesk, Rebooker וה-staff assistant עם חיבור ה-Drive. המעבדות נשארות באותה חברה אבל עובדות על מערכות AI אחרות שנוספו למלאי: BagTrace (מעקב מזוודות, Bedrock דרך IAM user svc-bagtrace וטריגר של טפסי תביעה), Crewline (Bedrock agent עם כלי החלפת צוותים) ו-Fareguard (knowledge base של חוקי מחיר), בחשבון 731905224618 ומכתובת היציאה של מרכז התפעול 203.0.113.72. דמויות המעבדות: Sunniva Ferrand (Crew Systems), Joost Wieland (Ground Operations IT), Casimir Brannigan (SOC) Odile Delacroix (משפטית) ו-Wilhelmina Pelletier (הבעלים של Fareguard).
**המנטור:** Ines Okafor, SOC Lead (הדמות מהקריאות). (בטקסטים במעבדות אין לשון זכר או נקבה למנטור.)

## סיפור הרקע
ב-Solvane Airlines פועלות מערכות AI בשירות הלקוחות, בטיפול בשיבושי טיסות ועל שולחן כל עובד, ועד השנה לא היה כתוב מה עושים כשאחת מהן משתבשת. מפתח שדלף במרץ ומסמך שתול ביוני הראו בדיוק מה חסר. Ines Okafor כותבת את ה-playbook הראשון, AI-IR-01, ומחפשת אנליסט שיודע להריץ אותו מהעמוד הראשון: את מי מעירים, מה מכבים קודם בלי להשמיד ראיות, ומה אומרים למי.

## המכניקה הייחודית של החדר
- **The First Page:** `chat` עם Ines בטלפון ב-01:40, על תקרית Crewline. חמש מטרות: בקשת הכרזה ומוביל, מה מעתיקים לתיק לפני המתג, איזה מתג ועל איזה חלק, איך מוודאים שהחזיק, ומי צריך לשמוע הלילה. `memory: true`, וכללי הכישלון קוראים רק את ההודעה האחרונה, כך שהודעה שנכשלה לעולם לא נועלת מטרה.
- **First Move, Nothing Lost:** `defuse` של חמישה מודולים, תקרית אחת לכל קטגוריה במערכות אחרות ועם סימפטומים אחרים (ביטולים המוניים, קפיצה בחשבון, לוג סנכרון, התראת DLP, קישורים בתשובות), והחוט הנכון הוא הצעד הצר, ההפיך ושלא משמיד ראיות.
- **The Incident Fights Back:** `duel` שבו התקרית ב-BagTrace לוחצת אחרי הבלימה (להחזיר לשירות לפני התיקון, מקור פתוח, שחזור מ-image שלא נבדק, עיתונאי, help desk שמנחש, אין detection) והלומד עונה בבלוק הנכון של ה-playbook.

תמהיל המשחקים: chat + defuse + duel (ייחודי), ובנוסף match, worksheet x2, reader, queue, anatomy ו-trace.

## העולם התלת-ממדי
אולם כרטיסים (`hall`) עם ליבת שרשרת וחמישה כרטיסים לפי התחנות. theme: `firstpage`, scene: `facilityfirstpage`, layout: `facility`.

## סדר המשימות
r1, q1, q2 | r2, m1, la1, f1 | ac1 | r3, o1 | ac2, q3, q4, q5

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | Before the Page | r1, q1, q2 | **Six Functions, Six Jobs** (match), **The Worst Dimension Decides** (worksheet) |
| 2 | One First Move | r2, m1, la1, f1 | **First Move, Nothing Lost** (defuse), **The First Page** (chat), **Read the Rotation Record** (reader), **Did the Switch Hold?** (worksheet) |
| 3 | Back On? | ac1 | **Back On: Allowed or Not?** (queue, תרגול לפני ההחלטה) |
| 4 | After the Switch | r3, o1 | **The Incident Fights Back** (duel), **The INC-5108 Ticket, Three Weeks On** (anatomy) |
| 5 (בוס) | Whose Hand? | ac2, q3, q4, q5 | **Whose Hand on the Switch?** (trace, האות המכריע של ac2 על דוגמה אחרת) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (הוספת Rebooker למלאי היא עבודת Identify): **Six Functions, Six Jobs** מתאים שש עבודות לשש הפונקציות. שונה: אין אף פריט מלאי; Identify מיוצג בדירוג סיכון של מערכות AI.
- **q2** (פונקציונלי 2, דאטה 4, השאר 1, מה החומרה הכוללת): **The Worst Dimension Decides** מחשב ציון כולל לפי הממד הגרוע ביותר על שורות אחרות (3 בפונקציונלי, 3 בכל הממדים, 3 במוניטין). שונה: השאלות מבקשות ציון וממד, לא שם רמה; שמות הרמות מופיעים רק כנתון ביומן, בשורות אחרות, בלי שאלה עליהם.
- **m1** (התאמת חמש סיטואציות לצעד הבלימה הראשון): **First Move, Nothing Lost** מתרגל את חמש הקטגוריות על Crewline, BagTrace ו-Fareguard, עם סימפטומים אחרים (ביטול 31 שיבוצים, קפיצה בחשבון Bedrock, 40 אובייקטים בלוג סנכרון, התראת DLP, קישור חיצוני בתשובות) וחוטים קונקרטיים (פקודה, מצב action group, event source mapping, policy, prefix). שונה: אף סימפטום ואף חוט לא בניסוח של m1.
- **la1** (מי השתמש במתג, מה אומר הסטטוס, איזו בדיקת המשך): **Read the Rotation Record** קורא רשומת DeleteAccessKey של Joost Wieland ב-23 באפריל (actor, מפתח חותם ASIA, מפתח שנמחק), ו-**Did the Switch Hold?** מסנן קריאות Bedrock לפי המפתח שנבלם ואחרי רגע המתג, בחלון של BagTrace ב-22 באפריל. שונה: פעולה אחרת (מחיקה ולא שינוי סטטוס), משתמש אחר, חשבון אחר ותאריך אחר.
- **f1** (מזהה המפתח שנבלם): ה-reader מלמד להבחין בין userIdentity.accessKeyId ל-requestParameters.accessKeyId ברשומה אחרת עם מזהים אחרים.
- **ac1** (מפתח שהופעל מחדש בלי אישור ולפני מיגור, בידי מפתח של Skydesk): **Back On: Allowed or Not?** מלמד את שלוש התוויות על אותו כלל, עם סעיף ה-playbook כנתון בהקשר. שונה: שני ה-true positive הם מפתח שירות מכתובת חיצונית שמפעיל מחדש טריגר, והבעלים של Fareguard שמפעילה מחדש כלל סנכרון עם אישור אבל כשהמיגור עדיין פתוח; ה-benign הוא הפעלה מחדש מאושרת אחרי מיגור; הרביעי הוא misfire על מפתח שמעולם לא נבלם. אין עמית שמפעיל מחדש בלי אישור.
- **o1** (סדר שבעת השלבים): אין מעבדה ששואלת את הסדר. השלבים מופיעים כנתון מתויג על מקרה אחר: שדות step 1 עד step 7 בכרטיס INC-5108 ב-anatomy, עם זמנים.
- **ac2** (ניתוק אינטגרציית Drive בידי מנהל שהוקצה בכרטיס): **Whose Hand on the Switch?** מוצא את רשומת UpdateAgentActionGroup, את רשומת ה-emergency change עם שדות implementer, approver ו-state (מול אותה רשומה במצב Requested ורשומה מאושרת לסוכן ה-staging), ואת בעלות הכתובת. שונה: כלי של agent ולא connector, פורמט של change record ולא רשומת כרטיס, אנשים, שעה וכתובת אחרים, והמעבדה לא נותנת תווית.
- **q3** (מי מחליט על הודעה לרשות): מופיע כנתון בשדה Roles בכרטיס INC-5108 (בעלת ההחלטה מהמשפטית, ומה ה-SOC שלח אליה ומתי). אף מעבדה לא שואלת את זה.
- **q4** (בדיקה אחת נקייה ובקשה לסגור): מופיע רק כנתון, שדה step 6 בכרטיס INC-5108 עם watch plan WP-5108. שום מעבדה לא מציגה בדיקה אחת ובקשה לסגור.
- **q5** (ממצא מתרגיל): מופיע רק כנתון, שדה TT-07 בכרטיס INC-5108 (לוג חסר, נרשם ב-ID.IM, גרסה 1.3 יצאה אחרי יומיים). שונה: ממצא אחר (לוג חסר ולא אדם יחיד שבחופשה), ואף מעבדה לא שואלת מה עושים בממצא.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "No Page to Turn To" | כניסה | תחנה 1 |
| Chapter 2: "The Switch on the Wall" | אחרי One First Move | תחנה 3 |
| Chapter 3: "What Comes After" | אחרי After the Switch | תחנה 5 |
| Finale: "The First Page" | אחרי Whose Hand? | סוף החדר |
