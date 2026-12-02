import { redirect } from "next/navigation";

/**
 * Enrolment no longer expires (0137): a student registers once and stays in.
 * This route used to be the 100-day renewal screen; an old link or bookmark to
 * it now goes straight to the dashboard.
 */
export default function RenewPage() {
  redirect("/dashboard");
}
