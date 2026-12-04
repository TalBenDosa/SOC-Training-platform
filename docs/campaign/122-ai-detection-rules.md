# תסריט חדר 122: Writing Detection Rules for AI Telemetry

**שם המבצע:** Operation Standing Order
**רמה:** מתקדם (ה-primers מקופלים, `fold: true`)
**העולם:** Pellham University (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): האפליקציות של האוניברסיטה קוראות ל-Amazon Bedrock כל היום, וה-SOC כותב את חוקי הזיהוי הראשונים שלו. המעבדות משתמשות באותו עולם אבל בנתונים אחרים מהמשימות הנבחנות.
**המנטור:** Ngozi Adeyemi, Detection Engineer (הדמות מהקריאות). (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
ל-Pellham אין אף חוק שצופה ב-Bedrock. חוק זיהוי הוא פקודת קבע: ה-SIEM מבצע אותו לפי לוח זמנים, יום ולילה, בדיוק כפי שנכתב. חוק רופף מציף את התור, חוק שגוי שותק, ושתיקה נראית בדיוק כמו ביטחון. Ngozi צריכה אנליסט שיודע לכתוב, לכייל ולתקן חוקים שתופסים את המקרים האמיתיים ומשאירים את האנליסטים בשקט בשאר הזמן.

## המכניקה הייחודית של החדר
- **Tune the Probing Rule:** `tune` עם שני חוגים (שגיאות AccessDenied בשעה ומספר מודלים שונים בשעה) מול עשר שעות מתויגות. אף חוגה לבדה לא מנצחת.
- **The Order That Floods the Queue:** `portal` בסביבת SIEM: חוק חדש מציף את התור, הלומד מוכיח מהלוגים שהחוק קרא שם של שירות AWS כאילו הוא כתובת חיצונית, סוגר כ-False Positive וחוזר לחוק עצמו.
- **Why Does the Query Return Nothing?:** `hunt` ב-KQL על טיוטת חוק IAM של עמית (DeleteRolePolicy), שבו כל טעות מחזירה את מה שהיא באמת מחזירה: ערך תצוגה, אותיות לא נכונות ושם שדה גולמי.

תמהיל המשחקים: hunt + portal + tune (ייחודי), ובנוסף reader x2, sort, worksheet, queue ו-trace.

## העולם התלת-ממדי
קמפוס (`campus`) עם מרכז ובו חמישה מבנים לפי התחנות. theme: `standingorder`, scene: `facilitystandingorder`, layout: `facility`.

## סדר המשימות
r1, q1, qf1 | la1 | r2, qf2, q2 | ac1 | r3, qf3, m1, o1, q3, f1

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | One Record, One Rule | r1, q1, qf1 | **Read a Sigma Rule Before It Runs** (reader), **Would the Rule Fire?** (sort) |
| 2 | The First Alert | la1 | המשימה הנבחנת |
| 3 | Counting | r2, qf2, q2 | **From Baseline to Threshold** (worksheet), **Tune the Probing Rule** (tune) |
| 4 | Fired Is Not Hostile | ac1 | **Three Credential Alerts, Three Labels** (queue) ו-**The Order That Floods the Queue** (portal), תרגול לפני ההחלטה |
| 5 (בוס) | The Silent Rule | r3, qf3, m1, o1, q3, f1 | **Read Two Correlation Rules** (reader), **Why Does the Query Return Nothing?** (hunt), **Is It Logged at All?** (trace, תרגול לפני q3) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (האם selection עם רשימה מתאים לרשומה עם eventName אחר): **Read a Sigma Rule** ו-**Would the Rule Fire?** מלמדים AND בתוך map ו-OR ברשימה על חוק IAM. שונה: אין פריט שבו שם האירוע מחוץ לרשימה (פריט כזה הוסר); ה-AND מודגם רק על שם משתמש שלא מתאים.
- **qf1** (מילוי חוק Sigma למחיקת הגדרת invocation logging): ה-reader מציג חוק IAM שלם עם `selection and not filter_rotation` ו-level medium. שונה: שירות אחר, שמות אירועים אחרים, רמה אחרת; שם ה-Delete של Bedrock לא מופיע.
- **la1** (למה החוק התריע על role מסונן, אילו שדות לכותרת, מה בודקים קודם): ה-sort מציג כותרת חלשה וכותרת חזקה של חוק S3 כנתון (פעולה ו-bucket, לא שדות זהות); ב-portal מופיעות ריצות pipeline כנתון ברשומת האירוע, וב-queue רשומת שינוי ורישום גישת חירום. שונה: אין פריט של role מסונן שמבצע פעולה לא מסוננת, ואף מעבדה לא מונה את שדות הכותרת.
- **qf2** (שאילתת סף ב-KQL): ה-hunt מלמד את שמות העמודות המשונים ב-AWSCloudTrail, ה-worksheet מלמד את הספירה הכפולה, וה-tune מלמד סף. שונה: ה-hunt מסנן ומציג עמודות ולא סופר, ה-tune סופר שגיאות ומודלים ולא קריאות, וה-fieldNotes מתארים את הצבירה במילים בלי KQL.
- **q2** (מה יקרה אם מורידים את הסף ל-250): ה-worksheet מלמד מיקום סף מעל השעה העמוסה ביותר וחישוב מרווח על ארבע זהויות אחרות. שונה: אף שאלה לא שואלת מה עושה הורדת סף.
- **ac1** (benign true positive עם בקשת שירות): ה-queue מלמד את שלוש התוויות על חוק IAM, וה-benign שבו מוכרע ברשומת שינוי (CHG-5512) שמכסה את המנהל, משתמש השירות והיום; ה-portal מלמד False Positive של לוגיקה. שונה: IAM ו-CloudTrail, לא proxy, לא שירות מורשה ולא אישור של ממונה הגנת מידע.
- **qf3** (חוק רצף temporal_ordered לפי userIdentity.arn בשעה): **Read Two Correlation Rules** מציג value_count ו-temporal_ordered כנתונים. שונה: התחברות בלי MFA ואז מחיקת guardrail, group-by לפי sourceIPAddress, חלון 2h.
- **m1** (התאמת סיבה לחוק שותק): ה-hunt מראה ערך תצוגה (IAM), אותיות לא נכונות ושם שדה גולמי על DeleteRolePolicy ב-iam.amazonaws.com; ה-trace מראה data events ו-lookback קצר על Lambda. שונה: אף מקרה מהמשימה (InvokeAgent, invokemodel, bedrock-runtime, eventName) לא מופיע.
- **o1** (סדר העבודה): בדף Analytics של ה-portal מופיעות הערות הבנייה של חוק ה-guardrail, לפי הסדר, כנתון ולא כשאלה.
- **q3** (InvokeAgent לא נרשם): **Is It Logged at All?** מראה את הסימן המכריע כנתונים בלבד (ספירת שורות אחרי כל סעיף, ואז ה-event selectors של ה-trail) על Lambda Invoke; ה-primer לא מנסח את המסקנה.
- **f1** (מפתח הגישה מרשומת la1): השדה מופיע בקריאה הראשונה, ובמעבדות `userIdentity.accessKeyId` מופיע רק כ-group-by בחוק ה-correlation. שונה: אין ערך מפתח באף מעבדה.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "No Rule Yet" | כניסה | תחנה 1 |
| Chapter 2: "The First Night" | אחרי The First Alert | תחנה 3 |
| Chapter 3: "Forty-Six Alerts" | אחרי Fired Is Not Hostile | תחנה 5 |
| Finale: "Standing Order" | אחרי The Silent Rule | סוף החדר |
