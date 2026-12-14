/** Every visible phishing case (client-safe: NO verdicts, indicators or explanations). */
import type { PhishCase } from "../types";
import { withRowSpots } from "../rowSpots";
import { case_ as mailboxStorageNotice } from "./mailbox-storage-notice";
import { case_ as parcelAddressText } from "./parcel-address-text";
import { case_ as staffPortalLogin } from "./staff-portal-login";
import { case_ as ergonomicChairSale } from "./ergonomic-chair-sale";
import { case_ as authenticatorReregistration } from "./authenticator-reregistration";
import { case_ as signInAppActivation } from "./sign-in-app-activation";
import { case_ as ceoQuickTask } from "./ceo-quick-task";
import { case_ as thankYouCardsRequest } from "./thank-you-cards-request";
import { case_ as courierTrackingText } from "./courier-tracking-text";
import { case_ as mobilePlanText } from "./mobile-plan-text";
import { case_ as containerBookingReply } from "./container-booking-reply";
import { case_ as voicemailNotification } from "./voicemail-notification";
import { case_ as ssoSessionPage } from "./sso-session-page";
import { case_ as fintechForumProgramme } from "./fintech-forum-programme";
import { case_ as supplierRemittanceUpdate } from "./supplier-remittance-update";
import { case_ as contractSignatureRequest } from "./contract-signature-request";
import { case_ as sharedFileViewer } from "./shared-file-viewer";
import { case_ as corporateCardAlertText } from "./corporate-card-alert-text";
import { case_ as streamingPaymentUpdate } from "./streaming-payment-update";
import { case_ as socialPageNotice } from "./social-page-notice";
import { case_ as walletActivityReview } from "./wallet-activity-review";
import { case_ as businessWalletReview } from "./business-wallet-review";
import { case_ as contestVoteText } from "./contest-vote-text";
import { case_ as membershipRenewalHold } from "./membership-renewal-hold";
import { case_ as walletSignInNotice } from "./wallet-sign-in-notice";
import { case_ as networkMessagePage } from "./network-message-page";
import { case_ as recruiterMessageLink } from "./recruiter-message-link";
import { case_ as deliveryUpdateThread } from "./delivery-update-thread";
import { case_ as staffSignInAddress } from "./staff-sign-in-address";
import { case_ as bankDeviceText } from "./bank-device-text";
import { case_ as emergencyContactsCheck } from "./emergency-contacts-check";
import { case_ as fareSystemsListPost } from "./fare-systems-list-post";
import { case_ as speakersCheckinInvite } from "./speakers-checkin-invite";
import { case_ as supplyAgreementEnvelope } from "./supply-agreement-envelope";
import { case_ as pumpPartsQuote } from "./pump-parts-quote";
import { case_ as maritimeBriefingRequest } from "./maritime-briefing-request";
import { case_ as assistantPermissionsPage } from "./assistant-permissions-page";
import { case_ as cardPaymentCheckText } from "./card-payment-check-text";
import { case_ as partnerFilesPage } from "./partner-files-page";
import { case_ as voiceMessageLink } from "./voice-message-link";
import { case_ as bookingCardPage } from "./booking-card-page";
import { case_ as bookingPaymentPage } from "./booking-payment-page";
import { case_ as importChargesText } from "./import-charges-text";
import { case_ as payrollRegisterMessage } from "./payroll-register-message";
import { case_ as portalCheckPage } from "./portal-check-page";
import { case_ as guestPhotosPage } from "./guest-photos-page";
import { case_ as meetingAppDownload } from "./meeting-app-download";
import { case_ as lineTransferText } from "./line-transfer-text";
import { case_ as missedDeliveryText } from "./missed-delivery-text";
import { case_ as howItWorks } from "./how-it-works";
import { PHISH_TUTORIAL_ID } from "../tutorial";

export const PHISH_CASES: PhishCase[] = [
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
].map(withRowSpots);

/**
 * The practice case (tutorial.ts): reachable by its URL and graded, but never in PHISH_CASES, so
 * the list, the case order, the play pack and progress never see it.
 */
export const PHISH_TUTORIAL: PhishCase = withRowSpots(howItWorks);

export function getPhishCase(id: string): PhishCase | undefined {
  return PHISH_CASES.find(c => c.id === id) ?? (id === PHISH_TUTORIAL_ID ? PHISH_TUTORIAL : undefined);
}
