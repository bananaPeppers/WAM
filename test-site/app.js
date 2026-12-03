// ============================================================================
// Written by: Bhaskar Koirala
// Date: Wed Dec 02 2026
// Description: Displays demo diagnostics and intercepts form submissions.
// ============================================================================

/*
 * Tiny helper shared by every page. It does NOT change what WAM sees -- it
 * only (1) shows which protocol the page is being served over, (2) warns when
 * that protocol doesn't match what a test needs, and (3) stops the demo forms
 * from actually submitting anywhere.
 */
// After the DOM is ready, populate test diagnostics and register form handlers.
document.addEventListener("DOMContentLoaded", function () {
  var proto = (location.protocol || "").replace(":", "") || "file";

  // Fill any <strong data-proto> with the current protocol.
  document.querySelectorAll("[data-proto]").forEach(function (el) {
    el.textContent = proto.toUpperCase();
  });

  // Show the referrer (QR tests only fire when it is empty).
  document.querySelectorAll("[data-referrer]").forEach(function (el) {
    el.textContent = document.referrer ? document.referrer : "(none)";
  });

  // Protocol-requirement banner (body[data-requires="http"|"https"]).
  var requires = document.body.getAttribute("data-requires");
  var banner = document.getElementById("proto-banner");
  if (banner && requires) {
    if (requires === proto) {
      banner.classList.add("ok");
      banner.textContent =
        "Served over " + proto.toUpperCase() + " — correct for this test.";
    } else {
      banner.classList.add("warn");
      banner.textContent =
        "This test needs " + requires.toUpperCase() + ". You are viewing it over " +
        proto.toUpperCase() + ", so WAM may report a different result " +
        "(see the note below).";
    }
  }

  // Never actually submit a demo form.
  // Attach a submit listener to each demo form.
  document.querySelectorAll("form").forEach(function (form) {
    // Cancel the browser's submit operation and show a local demo message.
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      window.alert("This is a test form — submission is blocked. Nothing was sent.");
    });
  });
});
