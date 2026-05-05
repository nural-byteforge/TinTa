/**
 * TinTa GAS Relay — thin forwarder
 *
 * This script validates the client key, swaps it for the VPS key,
 * and forwards the full request JSON to the VPS relay service.
 * All HTTP proxying happens on the VPS — not here.
 *
 * Script Properties required (Project Settings > Script Properties):
 *   VPS_URL  — full URL of the /relay endpoint, e.g. https://relay.example.com/relay
 *   VPS_KEY  — 64-char hex token shared with the VPS relay service
 *
 * Protocol: see docs/superpowers/specs/2026-04-30-tinta-phase1-design.md §6
 */

var AUTH_KEY = "4qdad0Rg7LglA4maM1dMBIZusXr69msQ";

function doPost(e) {
  try {
    var req = JSON.parse(e.postData.contents);

    if (req.k !== AUTH_KEY) {
      return _json({ e: "unauthorized" });
    }

    var props = PropertiesService.getScriptProperties();
    var vpsUrl = props.getProperty("VPS_URL");
    var vpsKey = props.getProperty("VPS_KEY");

    if (!vpsUrl || !vpsKey) {
      return _json({ e: "vps_unreachable" });
    }

    // Swap client key for VPS key before forwarding.
    // Single and batch (req.q) are both forwarded as-is; the VPS relay handles both.
    req.k = vpsKey;

    var opts = {
      method: "post",
      contentType: "application/json",
      payload: JSON.stringify(req),
      muteHttpExceptions: true,
      validateHttpsCertificates: true,
    };

    var resp;
    try {
      resp = UrlFetchApp.fetch(vpsUrl, opts);
    } catch (fetchErr) {
      return _json({ e: "vps_unreachable" });
    }

    return ContentService
      .createTextOutput(resp.getContentText())
      .setMimeType(ContentService.MimeType.JSON);

  } catch (err) {
    return _json({ e: String(err) });
  }
}

function doGet(e) {
  return HtmlService.createHtmlOutput(
    "<!DOCTYPE html><html><head><title>My App</title></head>" +
    '<body style="font-family:sans-serif;max-width:600px;margin:40px auto">' +
    "<h1>Welcome</h1><p>This application is running normally.</p>" +
    "</body></html>"
  );
}

function _json(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
