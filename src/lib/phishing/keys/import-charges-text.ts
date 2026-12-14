import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "import-charges-text",
  verdict: "legitimate",
  summary:
    "A real Veltra Post import-charges notice. On the phone it is word for word the classic parcel-fee lure: a courier text, a fee to pay before delivery, a link, a return-to-sender deadline. Since 1 July 2021 every parcel entering the EU owes import VAT, and since 1 January 2021 goods from the United Kingdom are imports. On DAP terms the buyer pays them, and express couriers clear the parcel as the buyer's customs representative, pay the VAT for them and text a payment link before delivery. So the shape of the text decides nothing; the rows do. " +
    "The link is on vltr.post, registered by Veltra Post N.V. since 2021, and the URL tool shows it ends on www.veltrapost.com (Veltra Post N.V. since 2008, same registrar and name servers) on the charges page for this parcel. The Pay button creates a checkout session and her browser is sent on to checkout.paylio.money, a host the brief never names: paylio.money belongs to Paylio Payments Europe S.A. since 2015, the checkout is for the merchant Veltra Post N.V., and the company card already paid Veltra Post import charges through Paylio twice this year. Veltra Post's own help page names the vltr.post/i/ link, the charges page and Paylio. " +
    "The amount is right to the cent. The purchase order is DAP Valencia, supplier invoice EUR 1,910.00 (goods 1,792.00 plus carriage 118.00). The import declaration filed in the hospital's name at 07:38 by Veltra Post's Spanish branch as direct representative shows a VAT base of EUR 1,910.00 (customs value plus transport to Valencia), no duty because the goods are of UK origin, and import VAT at 21 percent of EUR 401.10, released at 07:52. Veltra Post's published fee is 2.5 percent of VAT and duty with a minimum of EUR 12.95; 2.5 percent of 401.10 is 10.03, so the minimum applies, plus 21 percent VAT on the fee, EUR 2.72. 401.10 + 12.95 + 2.72 = 416.77. " +
    "She opened the charges page and the checkout and sent no card data (no request to the checkout after the page load). Tell her it is genuine and that she can pay it with the purchasing card on the charges page or in the Veltra Post app, as the accounts payable procedure says, and file the receipt on PO-2026-0784 so the import VAT is recovered in the VAT return. Nothing to block or report: blocking the VeltraPost sender ID or vltr.post would stop every delivery and import notice the hospital gets from its courier. One engine files vltr.post under 'URL shortener': that is what a brand's own short-link domain is. The WHOIS block shows who owns it, and that is what counts.",
  indicators: [],
  decoys: [
    { spot: "s14", explain: "A fee to pay before delivery is the classic smishing lever, and national warnings (INCIBE in Spain) tell people not to pay customs fees through links in texts that claim to come from a parcel company. Some carriers do send such links, for exactly this case: import charges. Carrier practice differs, so the evidence for this carrier counts: Veltra Post's help page describes an import-charges text with a vltr.post/i/ link, the tax office record shows the import VAT this parcel really owes, the company card paid Veltra Post import charges through Paylio twice this year, and the purchase order is DAP, so the buyer owes it." },
    { spot: "s13", explain: "A parcel-fee lure asks for a small round sum (EUR 1.99, 2.99). This amount is large and exact, and it can be recomputed: import VAT of EUR 401.10 on the declared base of EUR 1,910.00, plus the published minimum clearance fee of EUR 12.95 and VAT on it, EUR 2.72." },
    { spot: "s17", explain: "A return-to-sender deadline is pressure, and lures use it. This one is Veltra Post's published rule: parcels with unpaid charges go back 14 days after customs clearance, and customs released the parcel today, which puts the date at Tue 22 Dec." },
    { spot: "s16", explain: "The link path /i/ differs from the /t/ tracking links earlier in the thread, which can look like a change of hand. Veltra Post's help page describes vltr.post/i/<code> as its import-charges link, and the URL tool shows it ends on www.veltrapost.com for this parcel." },
    { spot: "s1", explain: "Alphanumeric sender IDs can be set by anyone who submits a text, so a text that lands in the genuine thread proves nothing by itself. Here the link, the domain owners and the records agree with the sender ID." },
    { spot: "e8", explain: "A POST with a body from her phone can look like data sent. It is the Pay button on veltrapost.com (58 bytes, no card form on that page) creating the checkout session; Veltra Post answers 303 to the Paylio checkout. She loaded the checkout and the next request from her phone is the checkout script; nothing was posted to the checkout." },
  ],
  actions: {
    required: [
      { action: "genuine_go_ahead", alt: ["notify_user"] },
      { action: "verify_out_of_band", optional: true },
      { action: "confirm_with_user", optional: true },
    ],
    wrong: ["block_number_mdm", "report_carrier", "report_junk_phone", "text_stop", "block_url", "block_ip", "report_brand", "reset_credentials", "bank_revoke_access", "bank_cancel_card", "hold_payment", "escalate_finance", "isolate_host"],
  },
  clears: [
    {
      spots: ["s16", "w1", "w2"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "The text's link is on vltr.post (registrant Veltra Post N.V. since 2021) and the URL tool shows a single 301 to www.veltrapost.com (registrant Veltra Post N.V. since 2008, same registrar CSC and the same name servers, certificate O=Veltra Post N.V.), where the charges page for parcel VP 7741 2058 63 opens.",
    },
    {
      spots: ["w3", "e9", "e14"], reason: "real_infrastructure", accept: ["brand_owned_domain", "usual_pattern"],
      explain: "The payment step runs on checkout.paylio.money: paylio.money belongs to Paylio Payments Europe S.A. since 2015 (MarkMonitor, certificate O=Paylio Payments Europe S.A.), the checkout names the merchant Veltra Post N.V. and the parcel, and Veltra Post's help page names Paylio as its payment provider. The purchasing card shows the same merchant, 'PAYLIO *VELTRA POST NV', for import charges on orders from Norway and Switzerland this year.",
    },
    {
      spots: ["e11", "e12", "e13"], reason: "expected_by_user", accept: ["approved_change"],
      explain: "The purchase order PO-2026-0784 is DAP Valencia, so the buyer owes the import charges; the supplier's dispatch notice gives the same tracking number and invoice total (EUR 1,910.00) and says Veltra Post will contact the receiver; the import declaration filed today in the hospital's name shows VAT base EUR 1,910.00 and import VAT EUR 401.10, paid by Veltra Post's Spanish branch as direct representative, released at 07:52, before the 08:47 text.",
    },
    {
      spots: ["s3", "s6", "e1", "e3"], reason: "known_thread", accept: ["usual_pattern"],
      explain: "The earlier texts check out against rows: her phone followed the 19 November and 4 December links to the Veltra Post tracking pages for a delivered parcel and for VP 7741 2058 63, the tracking number of PO-2026-0784. Today's text continues that shipment with the same number and supplier.",
    },
  ],
  scope: { recipients: [], accounts: [], hosts: [] },
  keyTerms: ["Import VAT and DAP"],
  skills: [
    "Following a payment link hop by hop and proving who owns each host (WHOIS, certificate, merchant on a hosted checkout)",
    "Recomputing import charges: VAT base under DAP, import VAT, the carrier's published fee",
    "Matching a courier notice to the purchase order, the supplier's dispatch notice and the import declaration",
    "Reading proxy rows to tell an opened payment page from a submitted card",
    "Why a fee by text is not a verdict: carrier policies differ, and import charges are the exception",
  ],
  reference:
    "Since 1 July 2021 the EU VAT e-commerce package removed the EUR 22 import VAT exemption, so every parcel entering the EU owes import VAT (European Commission, Customs formalities for low value consignments), and since 1 January 2021 goods from Great Britain enter Spain as imports (Agencia Tributaria, Brexit guidance). Express couriers clear such parcels as the receiver's customs representative and ask the receiver to pay duties and taxes through a link sent by text or email (DHL Express On Demand Delivery help pages); Royal Mail's scam advice says the only time it asks for payment by text or email is a customs fee. " +
    "The same surface is one of the most common smishing lures: INCIBE has warned repeatedly about texts impersonating Correos and other parcel companies that ask for a small customs fee by link and then take card data and the bank's SMS code, and the FTC warns about delivery texts that ask for a fee. Because the shape is identical, the link chain, the domain owners and the business records decide. Organisation, supplier, courier and payment provider are fictional.",
};
