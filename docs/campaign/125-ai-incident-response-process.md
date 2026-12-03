# תסריט חדר 125: AI Incident Response Process

**שם המבצע:** Operation First Page
**רמה:** מתקדם (ה-primers מקופלים, `fold: true`)
**העולם:** Solvane Airlines (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות). במשימות הנבחנות מופיעים Skydesk, Rebooker וה-staff assistant עם חיבור ה-Drive. המעבדות נשארות באותה חברה אבל עובדות על מערכות AI אחרות שנוספו למלאי: BagTrace (מעקב מזוודות, Bedrock דרך IAM user svc-bagtrace וטריגר של טפסי תביעה), Crewline (Bedrock agent עם כלי החלפת צוותים) ו-Fareguard (knowledge base של חוקי מחיר), בחשבון 731905224618 ומכתובת היציאה של מרכז התפעול 203.0.113.72. דמויות המעבדות: Sunniva Ferrand (Crew Systems), Joost Wieland (Ground Operations IT), Casimir Brannigan (SOC) ו-Odile Delacroix (משפטית).
**המנטור:** Ines Okafor, SOC Lead (הדמות מהקריאות). (בטקסטים במעבדות אין לשון זכר או נקבה למנטור.)

## סיפור הרקע
ב-Solvane Airlines פועלות מערכות AI בשירות הלקוחות, בטיפול בשיבושי טיסות ועל שולחן כל עובד, ועד השנה לא היה כתוב מה עושים כשאחת מהן משתבשת. מפתח שדלף במרץ ומסמך שתול ביוני הראו בדיוק מה חסר. Ines Okafor כותבת את ה-playbook הראשון, AI-IR-01, ומחפשת אנליסט שיודע להריץ אותו מהעמוד הראשון: את מי מעירים, מה מכבים קודם בלי להשמיד ראיות, ומה אומרים למי.

## המכניקה הייחודית של החדר
- **The First Page:** `chat` עם Ines בטלפון ב-01:40, על תקרית Crewline. חמש מטרות: בקשת הכרזה ומוביל, מה מעתיקים לתיק לפני המתג, איזה מתג ועל איזה חלק, איך מוודאים שהחזיק, ומי צריך לשמוע הלילה. `memory: true`, וכללי הכישלון קוראים רק את ההודעה האחרונה, כך שהודעה שנכשלה לעולם לא נועלת מטרה.
- **First Move, Nothing Lost:** `defuse` של חמישה מודולים, תקרית אחת לכל קטגוריה במערכות אחרות, והחוט הנכון הוא הצעד הצר, ההפיך ושלא משמיד ראיות.
- **The Incident Fights Back:** `duel` שבו התקרית ב-BagTrace לוחצת אחרי הבלימה (להחזיר לשירות לפני התיקון, בדיקה נקייה אחת, עיתונאי, אין detection, ממצא מתרגיל) והלומד עונה בבלוק הנכון של ה-playbook.

תמהיל המשחקים: chat + defuse + duel (ייחודי), ובנוסף match, worksheet x2, reader, queue ו-trace.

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
| 4 | After the Switch | r3, o1 | **The Incident Fights Back** (duel) |
| 5 (בוס) | Whose Hand? | ac2, q3, q4, q5 | **Whose Hand on the Switch?** (trace, האות המכריע של ac2 על דוגמה אחרת) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (הוספת Rebooker למלאי היא עבודת Identify): **Six Functions, Six Jobs** מתאים שש עבודות לשש הפונקציות. שונה: אין אף פריט מלאי; Identify מיוצג בדירוג סיכון של מערכות AI.
- **q2** (פונקציונלי 2, דאטה 4, השאר 1, מה החומרה הכוללת): **The Worst Dimension Decides** מחשב ציון כולל לפי הממד הגרוע ביותר על שורות אחרות (3 בפונקציונלי, 3 בכל הממדים, 3 במוניטין). שונה: השאלות מבקשות ציון וממד, לא שם רמה; שמות הרמות מופיעים רק כנתון ביומן, בשורות אחרות.
- **m1** (התאמת חמש סיטואציות לצעד הבלימה הראשון): **First Move, Nothing Lost** מתרגל את חמש הקטגוריות על Crewline, BagTrace ו-Fareguard, עם חוטים קונקרטיים (פקודה, מצב action group, event source mapping, policy, prefix). שונה: אף חוט לא בניסוח של m1.
- **la1** (מי השתמש במתג, מה אומר הסטטוס, איזו בדיקת המשך): **Read the Rotation Record** קורא רשומת DeleteAccessKey של Joost Wieland ב-23 באפריל (actor, מפתח חותם ASIA, מפתח שנמחק), ו-**Did the Switch Hold?** מסנן קריאות Bedrock לפי המפתח שנבלם ואחרי רגע המתג, בחלון של BagTrace ב-22 באפריל. שונה: פעולה אחרת (מחיקה ולא שינוי סטטוס), משתמש אחר, חשבון אחר ותאריך אחר.
- **f1** (מזהה המפתח שנבלם): ה-reader מלמד להבחין בין userIdentity.accessKeyId ל-requestParameters.accessKeyId ברשומה אחרת עם מזהים אחרים.
- **ac1** (מפתח שהופעל מחדש בלי אישור ולפני מיגור, בידי מפתח של Skydesk): **Back On: Allowed or Not?** מלמד את שלוש התוויות על אותו כלל. שונה: ה-true positive הוא מפתח שירות מכתובת חיצונית שמפעיל מחדש טריגר; ה-benign הוא הפעלה מחדש מאושרת אחרי מיגור; השלישי הוא misfire על מפתח שמעולם לא נבלם. אין עמית שמפעיל מחדש בלי אישור.
- **o1** (סדר שבעת השלבים): אין מעבדה ששואלת את הסדר. השלבים מופיעים כנתון: רשומות הכרטיס INC-5032 ב-trace (step 1 עד step 4), סגירת המיגור לפני החזרה מדורגת ב-queue, והמיגור לפני השחזור ב-duel.
- **ac2** (ניתוק אינטגרציית Drive בידי מנהל שהוקצה בכרטיס): **Whose Hand on the Switch?** מוצא את רשומת UpdateAgentActionGroup, את רשומת הכרטיס שמקצה ומאשרת (מול הצעה שאינה אישור), ואת בעלות הכתובת. שונה: כלי של agent ולא connector, אנשים, שעה וכתובת אחרים, והמעבדה לא נותנת תווית.
- **q3** (מי מחליט על הודעה לרשות): מופיע כנתון ברשומת "Roles" בכרטיס INC-5032 שב-trace, ובהסבר של מהלך העיתונאי ב-duel. אף מעבדה לא שואלת את זה.
- **q4** (בדיקה אחת נקייה ובקשה לסגור): ב-duel, מהלך של בדיקת טופס אחת ב-BagTrace נענה בכרטיס "Watch plan WP-5108" עם נתונים קונקרטיים. שונה: מערכת אחרת, וניסוח של תוכנית ולא של כלל.
- **q5** (ממצא מתרגיל): ב-duel, ממצא TT-07 (לא ידוע איפה נרשמים טפסי התביעה) נענה בכרטיס גרסה 1.3 של AI-IR-01 עם תאריכים. שונה: ממצא אחר לגמרי (לוג חסר ולא אדם יחיד שבחופשה).

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "No Page to Turn To" | כניסה | תחנה 1 |
| Chapter 2: "The Switch on the Wall" | אחרי One First Move | תחנה 3 |
| Chapter 3: "What Comes After" | אחרי After the Switch | תחנה 5 |
| Finale: "The First Page" | אחרי Whose Hand? | סוף החדר |
