import "server-only";
/** Answer keys (verdict, indicators, explanations). Server only: the grade API reads them. */
import type { PhishKey } from "../types";
import { key as mailboxStorageNotice } from "./mailbox-storage-notice";
import { key as parcelAddressText } from "./parcel-address-text";
import { key as staffPortalLogin } from "./staff-portal-login";
import { key as ergonomicChairSale } from "./ergonomic-chair-sale";
import { key as authenticatorReregistration } from "./authenticator-reregistration";
import { key as signInAppActivation } from "./sign-in-app-activation";
import { key as ceoQuickTask } from "./ceo-quick-task";
import { key as thankYouCardsRequest } from "./thank-you-cards-request";
import { key as courierTrackingText } from "./courier-tracking-text";
import { key as mobilePlanText } from "./mobile-plan-text";
import { key as containerBookingReply } from "./container-booking-reply";
import { key as voicemailNotification } from "./voicemail-notification";
import { key as ssoSessionPage } from "./sso-session-page";
import { key as fintechForumProgramme } from "./fintech-forum-programme";
import { key as supplierRemittanceUpdate } from "./supplier-remittance-update";
import { key as contractSignatureRequest } from "./contract-signature-request";
import { key as sharedFileViewer } from "./shared-file-viewer";
import { key as corporateCardAlertText } from "./corporate-card-alert-text";
import { key as streamingPaymentUpdate } from "./streaming-payment-update";
import { key as socialPageNotice } from "./social-page-notice";
import { key as walletActivityReview } from "./wallet-activity-review";
import { key as businessWalletReview } from "./business-wallet-review";
import { key as contestVoteText } from "./contest-vote-text";
import { key as membershipRenewalHold } from "./membership-renewal-hold";
import { key as walletSignInNotice } from "./wallet-sign-in-notice";
import { key as networkMessagePage } from "./network-message-page";
import { key as recruiterMessageLink } from "./recruiter-message-link";
import { key as deliveryUpdateThread } from "./delivery-update-thread";
import { key as staffSignInAddress } from "./staff-sign-in-address";
import { key as bankDeviceText } from "./bank-device-text";
import { key as emergencyContactsCheck } from "./emergency-contacts-check";
import { key as fareSystemsListPost } from "./fare-systems-list-post";
import { key as speakersCheckinInvite } from "./speakers-checkin-invite";
import { key as supplyAgreementEnvelope } from "./supply-agreement-envelope";
import { key as pumpPartsQuote } from "./pump-parts-quote";
import { key as maritimeBriefingRequest } from "./maritime-briefing-request";
import { key as assistantPermissionsPage } from "./assistant-permissions-page";
import { key as cardPaymentCheckText } from "./card-payment-check-text";
import { key as partnerFilesPage } from "./partner-files-page";
import { key as voiceMessageLink } from "./voice-message-link";
import { key as bookingCardPage } from "./booking-card-page";
import { key as bookingPaymentPage } from "./booking-payment-page";
import { key as importChargesText } from "./import-charges-text";
import { key as payrollRegisterMessage } from "./payroll-register-message";
import { key as portalCheckPage } from "./portal-check-page";
import { key as guestPhotosPage } from "./guest-photos-page";
import { key as meetingAppDownload } from "./meeting-app-download";
import { key as lineTransferText } from "./line-transfer-text";
import { key as missedDeliveryText } from "./missed-delivery-text";
import { key as howItWorks } from "./how-it-works";
import { PHISH_TUTORIAL_ID } from "../tutorial";

export const PHISH_KEYS: PhishKey[] = [
  mailboxStorageNotice,
  parcelAddressText,
  staffPortalLogin,
  ergonomicChairSale,
  authenticatorReregistration,
  signInAppActivation,
  ceoQuickTask,
  thankYouCardsRequest,
  courierTrackingText,
  mobilePlanText,
  containerBookingReply,
  voicemailNotification,
  ssoSessionPage,
  fintechForumProgramme,
  supplierRemittanceUpdate,
  contractSignatureRequest,
  sharedFileViewer,
  corporateCardAlertText,
  streamingPaymentUpdate,
  socialPageNotice,
  walletActivityReview,
  businessWalletReview,
  contestVoteText,
  membershipRenewalHold,
  walletSignInNotice,
  networkMessagePage,
  recruiterMessageLink,
  deliveryUpdateThread,
  staffSignInAddress,
  bankDeviceText,
  emergencyContactsCheck,
  fareSystemsListPost,
  speakersCheckinInvite,
  supplyAgreementEnvelope,
  pumpPartsQuote,
  maritimeBriefingRequest,
  assistantPermissionsPage,
  cardPaymentCheckText,
  partnerFilesPage,
  voiceMessageLink,
  bookingCardPage,
  bookingPaymentPage,
  importChargesText,
  payrollRegisterMessage,
  portalCheckPage,
  guestPhotosPage,
  meetingAppDownload,
  lineTransferText,
  missedDeliveryText,
];

/** The practice case's key (tutorial.ts): graded like any case, never credited with XP. */
export const PHISH_TUTORIAL_KEY: PhishKey = howItWorks;

export function getPhishKey(id: string): PhishKey | undefined {
  return PHISH_KEYS.find(k => k.id === id) ?? (id === PHISH_TUTORIAL_ID ? PHISH_TUTORIAL_KEY : undefined);
}
