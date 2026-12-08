import "server-only";
/** Answer keys (verdict, indicators, explanations). Server only: the grade API reads them. */
import type { PhishKey } from "../types";
import { key as mailboxStorageNotice } from "./mailbox-storage-notice";
import { key as parcelAddressText } from "./parcel-address-text";
import { key as staffPortalLogin } from "./staff-portal-login";
import { key as ergonomicChairSale } from "./ergonomic-chair-sale";
import { key as authenticatorReregistration } from "./authenticator-reregistration";
import { key as ceoQuickTask } from "./ceo-quick-task";
import { key as courierTrackingText } from "./courier-tracking-text";
import { key as mobilePlanText } from "./mobile-plan-text";
import { key as containerBookingReply } from "./container-booking-reply";
import { key as voicemailNotification } from "./voicemail-notification";
import { key as ssoSessionPage } from "./sso-session-page";
import { key as fintechForumProgramme } from "./fintech-forum-programme";
import { key as supplierRemittanceUpdate } from "./supplier-remittance-update";
import { key as crmNewSignIn } from "./crm-new-sign-in";
import { key as sharedFileViewer } from "./shared-file-viewer";
import { key as corporateCardAlertText } from "./corporate-card-alert-text";

export const PHISH_KEYS: PhishKey[] = [
  mailboxStorageNotice,
  parcelAddressText,
  staffPortalLogin,
  ergonomicChairSale,
  authenticatorReregistration,
  ceoQuickTask,
  courierTrackingText,
  mobilePlanText,
  containerBookingReply,
  voicemailNotification,
  ssoSessionPage,
  fintechForumProgramme,
  supplierRemittanceUpdate,
  crmNewSignIn,
  sharedFileViewer,
  corporateCardAlertText,
];

export function getPhishKey(id: string): PhishKey | undefined {
  return PHISH_KEYS.find(k => k.id === id);
}
