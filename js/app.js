//=====================================================================
//     APPLICATION JAVASCRIPT (PURE WEB CRYPTO API, ZERO EXTERNAL LIBS)
//=====================================================================

    (function () {
      "use strict";

      /* -------------------------------------------------------------------
         1. ĐỊNH DẠNG CONTAINER NHỊ PHÂN (.enc)
            Bố cục byte:
            [0..6]       : Magic header 7 bytes = "HYBRSA1"
            [7..10]      : Uint32BE độ dài phần metadata JSON (metaLen)
            [11..11+m-1] : Metadata JSON UTF-8 (ví dụ: {"v":1,"name":"...","type":"...","stripped":false})
            Tiếp theo    : Uint32BE độ dài khóa AES đã mã hóa bằng RSA-OAEP (wrappedLen)
            Tiếp theo    : Wrapped AES-256 key bytes (wrappedLen bytes)
            Tiếp theo    : 12-byte AES-GCM IV (12 bytes)
            Phần còn lại : Ciphertext + Authentication Tag của AES-GCM
         ------------------------------------------------------------------- */
      const MAGIC_BYTES = new Uint8Array([0x48, 0x59, 0x42, 0x52, 0x53, 0x41, 0x31]); // "HYBRSA1"
      const AES_IV_LENGTH = 12;
      const AES_KEY_LENGTH = 256;
      const RSA_HASH = "SHA-256";
      const MAX_REASONABLE_META_BYTES = 1024 * 1024; // Chặn file hỏng có độ dài metadata bất thường

      /* -------------------------------------------------------------------
         2. TRẠNG THÁI TRONG BỘ NHỚ PHIÊN (IN-MEMORY ONLY, KHÔNG LƯU DISK)
         ------------------------------------------------------------------- */
      const state = {
        themeMode: "auto", // "auto" | "light" | "dark"
        keyBits: 2048,
        lastFingerprint: null,
        encFile: null,
        encOutputBlob: null,
        encOutputFilename: null,
        decFile: null,
        decOutputBlob: null,
        decOutputFilename: null,
        isBusy: false
      };

      /* -------------------------------------------------------------------
         3. THAM CHIẾU DOM ELEMENTS
         ------------------------------------------------------------------- */
      const el = {
        cryptoSupportBadge: document.getElementById("cryptoSupportBadge"),
        themeToggleBtn: document.getElementById("themeToggleBtn"),
        themeIcon: document.getElementById("themeIcon"),
        themeLabel: document.getElementById("themeLabel"),
        wipeAllBtn: document.getElementById("wipeAllBtn"),

        keyLengthSelect: document.getElementById("keyLengthSelect"),
        keyLengthWarning: document.getElementById("keyLengthWarning"),
        generateKeysBtn: document.getElementById("generateKeysBtn"),
        generateBtnContent: document.getElementById("generateBtnContent"),
        genStatusBadge: document.getElementById("genStatusBadge"),
        genMetrics: document.getElementById("genMetrics"),
        metaKeyBits: document.getElementById("metaKeyBits"),
        metaGenTime: document.getElementById("metaGenTime"),
        metaFingerprint: document.getElementById("metaFingerprint"),

        verifyPairBtn: document.getElementById("verifyPairBtn"),
        verifyResultBox: document.getElementById("verifyResultBox"),

        publicKeyTextarea: document.getElementById("publicKeyTextarea"),
        privateKeyTextarea: document.getElementById("privateKeyTextarea"),
        pubKeyStatus: document.getElementById("pubKeyStatus"),
        privKeyStatus: document.getElementById("privKeyStatus"),
        uploadPubKeyInput: document.getElementById("uploadPubKeyInput"),
        uploadPrivKeyInput: document.getElementById("uploadPrivKeyInput"),
        copyPubKeyBtn: document.getElementById("copyPubKeyBtn"),
        copyPrivKeyBtn: document.getElementById("copyPrivKeyBtn"),
        downloadPubKeyBtn: document.getElementById("downloadPubKeyBtn"),
        downloadPrivKeyBtn: document.getElementById("downloadPrivKeyBtn"),
        clearPubKeyBtn: document.getElementById("clearPubKeyBtn"),
        clearPrivKeyBtn: document.getElementById("clearPrivKeyBtn"),

        encDropzone: document.getElementById("encDropzone"),
        encryptFileInput: document.getElementById("encryptFileInput"),
        encSelectedFileInfo: document.getElementById("encSelectedFileInfo"),
        stripMetadataCheckbox: document.getElementById("stripMetadataCheckbox"),
        encryptBtn: document.getElementById("encryptBtn"),
        encryptBtnText: document.getElementById("encryptBtnText"),
        downloadEncBtn: document.getElementById("downloadEncBtn"),
        encStatusBadge: document.getElementById("encStatusBadge"),
        encProgressWrap: document.getElementById("encProgressWrap"),
        encProgressBar: document.getElementById("encProgressBar"),
        encProgressText: document.getElementById("encProgressText"),
        encProgressPct: document.getElementById("encProgressPct"),
        encResultBox: document.getElementById("encResultBox"),

        decDropzone: document.getElementById("decDropzone"),
        decryptFileInput: document.getElementById("decryptFileInput"),
        decSelectedFileInfo: document.getElementById("decSelectedFileInfo"),
        decryptBtn: document.getElementById("decryptBtn"),
        decryptBtnText: document.getElementById("decryptBtnText"),
        downloadDecBtn: document.getElementById("downloadDecBtn"),
        decStatusBadge: document.getElementById("decStatusBadge"),
        decProgressWrap: document.getElementById("decProgressWrap"),
        decProgressBar: document.getElementById("decProgressBar"),
        decProgressText: document.getElementById("decProgressText"),
        decProgressPct: document.getElementById("decProgressPct"),
        decResultBox: document.getElementById("decResultBox"),

        activityLogList: document.getElementById("activityLogList"),
        clearLogBtn: document.getElementById("clearLogBtn"),
        toast: document.getElementById("toast")
      };

      /* -------------------------------------------------------------------
         4. TIỆN ÍCH GIAO DIỆN, ĐỊNH DẠNG & NHẬT KÝ
         ------------------------------------------------------------------- */
      let toastTimer = null;
      function showToast(message) {
        el.toast.textContent = message;
        el.toast.classList.add("show");
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => {
          el.toast.classList.remove("show");
        }, 2800);
      }

      function nowTimeString() {
        const d = new Date();
        return d.toLocaleTimeString("vi-VN", { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0");
      }

      function appendLog(level, title, detail) {
        const item = document.createElement("div");
        item.className = "log-item";

        const badgeClass =
          level === "success" ? "badge-success" :
          level === "warning" ? "badge-warning" :
          level === "danger" ? "badge-danger" : "badge-neutral";

        const top = document.createElement("div");
        top.className = "log-top";

        const badge = document.createElement("span");
        badge.className = "badge " + badgeClass;
        badge.textContent = title;

        const time = document.createElement("span");
        time.className = "log-time";
        time.textContent = nowTimeString();

        top.appendChild(badge);
        top.appendChild(time);

        const msg = document.createElement("div");
        msg.className = "log-msg";
        msg.textContent = detail;

        item.appendChild(top);
        item.appendChild(msg);

        el.activityLogList.prepend(item);
      }

      function formatBytes(bytes) {
        if (!Number.isFinite(bytes) || bytes < 0) return "—";
        if (bytes === 0) return "0 B";
        const units = ["B", "KB", "MB", "GB", "TB"];
        const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
        const val = bytes / Math.pow(1024, idx);
        return (idx === 0 ? val : val.toFixed(2)) + " " + units[idx];
      }

      function sanitizeFilename(name, fallback = "file-da-giai-ma") {
        if (typeof name !== "string" || !name.trim()) return fallback;
        // Loại bỏ ký tự đường dẫn hoặc ký tự điều khiển nguy hiểm
        const base = name.split(/[/\\]/).pop().replace(/[\x00-\x1f\x7f]/g, "_").trim();
        return base || fallback;
      }

      function setProgress(prefix, pct, text) {
        const wrap = prefix === "enc" ? el.encProgressWrap : el.decProgressWrap;
        const bar = prefix === "enc" ? el.encProgressBar : el.decProgressBar;
        const label = prefix === "enc" ? el.encProgressText : el.decProgressText;
        const pctEl = prefix === "enc" ? el.encProgressPct : el.decProgressPct;

        const clamped = Math.max(0, Math.min(100, Math.round(pct)));
        wrap.classList.add("active");
        bar.style.width = clamped + "%";
        pctEl.textContent = clamped + "%";
        if (text) label.textContent = text;
      }

      function hideProgress(prefix) {
        const wrap = prefix === "enc" ? el.encProgressWrap : el.decProgressWrap;
        const bar = prefix === "enc" ? el.encProgressBar : el.decProgressBar;
        wrap.classList.remove("active");
        bar.style.width = "0%";
      }

      function setBusy(busy) {
        state.isBusy = busy;
        el.generateKeysBtn.disabled = busy;
        el.verifyPairBtn.disabled = busy;
        el.wipeAllBtn.disabled = busy;
        el.keyLengthSelect.disabled = busy;
        updateActionButtons();
      }

      function updateActionButtons() {
        const hasPub = Boolean(el.publicKeyTextarea.value.trim());
        const hasPriv = Boolean(el.privateKeyTextarea.value.trim());

        el.encryptBtn.disabled = state.isBusy || !state.encFile || !hasPub;
        el.decryptBtn.disabled = state.isBusy || !state.decFile || !hasPriv;

        el.copyPubKeyBtn.disabled = !hasPub;
        el.downloadPubKeyBtn.disabled = !hasPub;
        el.copyPrivKeyBtn.disabled = !hasPriv;
        el.downloadPrivKeyBtn.disabled = !hasPriv;
      }

      /* -------------------------------------------------------------------
         5. CHUYỂN ĐỔI PEM <-> ARRAYBUFFER & WEB CRYPTO HELPERS
         ------------------------------------------------------------------- */
      function arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        const chunkSize = 0x8000; // 32KB chunk tránh tràn call stack khi dùng String.fromCharCode.apply
        let binary = "";
        for (let i = 0; i < bytes.length; i += chunkSize) {
          const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
          binary += String.fromCharCode.apply(null, slice);
        }
        return btoa(binary);
      }

      function base64ToArrayBuffer(base64) {
        const clean = base64.replace(/\s+/g, "");
        const binary = atob(clean);
        const len = binary.length;
        const bytes = new Uint8Array(len);
        for (let i = 0; i < len; i++) {
          bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
      }

      function formatPem(base64Str, label) {
        const lines = base64Str.match(/.{1,64}/g) || [];
        return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
      }

      function parsePemToArrayBuffer(pemText, expectedLabel) {
        if (typeof pemText !== "string" || !pemText.trim()) {
          throw new Error(`Nội dung ${expectedLabel} đang trống.`);
        }
        const normalized = pemText.replace(/\r\n/g, "\n").trim();
        const regex = new RegExp(`-----BEGIN ${expectedLabel}-----([\\s\\S]*?)-----END ${expectedLabel}-----`);
        const match = normalized.match(regex);
        if (!match || !match[1] || !match[1].trim()) {
          throw new Error(`Không tìm thấy khung hợp lệ -----BEGIN ${expectedLabel}----- ... -----END ${expectedLabel}-----.`);
        }
        try {
          return base64ToArrayBuffer(match[1].trim());
        } catch {
          throw new Error(`Dữ liệu Base64 bên trong ${expectedLabel} không hợp lệ.`);
        }
      }

      async function importPublicKeyFromPem(pemText) {
        const derBuffer = parsePemToArrayBuffer(pemText, "PUBLIC KEY");
        return crypto.subtle.importKey(
          "spki",
          derBuffer,
          { name: "RSA-OAEP", hash: { name: RSA_HASH } },
          true,
          ["encrypt"]
        );
      }

      async function importPrivateKeyFromPem(pemText) {
        const derBuffer = parsePemToArrayBuffer(pemText, "PRIVATE KEY");
        return crypto.subtle.importKey(
          "pkcs8",
          derBuffer,
          { name: "RSA-OAEP", hash: { name: RSA_HASH } },
          true,
          ["decrypt"]
        );
      }

      async function computeSpkiFingerprint(spkiArrayBuffer) {
        const digest = await crypto.subtle.digest("SHA-256", spkiArrayBuffer);
        const hex = Array.from(new Uint8Array(digest))
          .slice(0, 6)
          .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
          .join(":");
        return hex;
      }

      function refreshKeyBadges() {
        const pubVal = el.publicKeyTextarea.value.trim();
        const privVal = el.privateKeyTextarea.value.trim();

        if (!pubVal) {
          el.pubKeyStatus.className = "badge badge-neutral";
          el.pubKeyStatus.textContent = "Trống";
        } else if (pubVal.includes("-----BEGIN PUBLIC KEY-----") && pubVal.includes("-----END PUBLIC KEY-----")) {
          el.pubKeyStatus.className = "badge badge-success";
          el.pubKeyStatus.textContent = "Sẵn sàng (PEM)";
        } else {
          el.pubKeyStatus.className = "badge badge-warning";
          el.pubKeyStatus.textContent = "Dạng PEM chưa chuẩn";
        }

        if (!privVal) {
          el.privKeyStatus.className = "badge badge-neutral";
          el.privKeyStatus.textContent = "Trống";
        } else if (privVal.includes("-----BEGIN PRIVATE KEY-----") && privVal.includes("-----END PRIVATE KEY-----")) {
          el.privKeyStatus.className = "badge badge-success";
          el.privKeyStatus.textContent = "Sẵn sàng (PEM)";
        } else {
          el.privKeyStatus.className = "badge badge-warning";
          el.privKeyStatus.textContent = "Dạng PEM chưa chuẩn";
        }

        updateActionButtons();
      }

      /* -------------------------------------------------------------------
         6. SINH KHÓA RSA-OAEP & KIỂM TRA CẶP KHÓA KHỚP NHAU
         ------------------------------------------------------------------- */
      function updateKeyLengthHint() {
        const bits = Number(el.keyLengthSelect.value);
        state.keyBits = bits;

        if (bits === 1024) {
          el.keyLengthWarning.className = "alert-box alert-warning";
          el.keyLengthWarning.innerHTML =
            "<strong>Cảnh báo 1024-bit:</strong> Độ dài 1024-bit hiện đã yếu theo chuẩn mật mã học hiện đại. Chỉ nên chọn để thử nghiệm nhanh/demo, <strong>không dùng cho dữ liệu nhạy cảm thực tế</strong>.";
        } else if (bits === 4096) {
          el.keyLengthWarning.className = "alert-box alert-info";
          el.keyLengthWarning.innerHTML =
            "<strong>Lưu ý 4096-bit:</strong> Mức bảo mật cao hơn, nhưng thời gian sinh khóa RSA-4096 trên trình duyệt có thể lâu hơn đáng kể so với 2048-bit.";
        } else {
          el.keyLengthWarning.className = "alert-box alert-info";
          el.keyLengthWarning.innerHTML =
            "<strong>Khuyên dùng 2048-bit:</strong> Đáp ứng tốt nhu cầu mã hóa lai RSA-OAEP + AES-256-GCM với tốc độ sinh khóa nhanh và ổn định trên đa số thiết bị.";
        }
      }

      async function handleGenerateKeys() {
        if (!window.crypto || !window.crypto.subtle) {
          showToast("Trình duyệt không hỗ trợ Web Crypto API (cần HTTPS hoặc localhost).");
          return;
        }

        const modulusLength = Number(el.keyLengthSelect.value);
        setBusy(true);
        el.genStatusBadge.className = "badge badge-warning";
        el.genStatusBadge.textContent = `Đang sinh RSA-${modulusLength}...`;
        el.generateBtnContent.innerHTML = '<span class="spinner"></span> Đang sinh khóa...';

        // Yield một nhịp để trình duyệt render trạng thái loading trước khi sinh khóa RSA
        await new Promise((r) => setTimeout(r, 30));

        const t0 = performance.now();
        try {
          const keyPair = await crypto.subtle.generateKey(
            {
              name: "RSA-OAEP",
              modulusLength: modulusLength,
              publicExponent: new Uint8Array([1, 0, 1]), // 65537
              hash: { name: RSA_HASH }
            },
            true, // extractable để xuất PEM
            ["encrypt", "decrypt"]
          );

          const spkiBuffer = await crypto.subtle.exportKey("spki", keyPair.publicKey);
          const pkcs8Buffer = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

          const pubPem = formatPem(arrayBufferToBase64(spkiBuffer), "PUBLIC KEY");
          const privPem = formatPem(arrayBufferToBase64(pkcs8Buffer), "PRIVATE KEY");
          const fingerprint = await computeSpkiFingerprint(spkiBuffer);
          const elapsedMs = performance.now() - t0;

          el.publicKeyTextarea.value = pubPem;
          el.privateKeyTextarea.value = privPem;
          state.keyBits = modulusLength;
          state.lastFingerprint = fingerprint;

          el.genStatusBadge.className = "badge badge-success";
          el.genStatusBadge.textContent = `Đã tạo RSA-${modulusLength}`;
          el.genMetrics.style.display = "grid";
          el.metaKeyBits.textContent = `${modulusLength}-bit`;
          el.metaGenTime.textContent = `${elapsedMs.toFixed(0)} ms`;
          el.metaFingerprint.textContent = fingerprint;

          el.verifyResultBox.style.display = "none";
          refreshKeyBadges();
          appendLog(
            "success",
            `Sinh khóa RSA-${modulusLength}`,
            `Tạo thành công cặp khóa trong ${elapsedMs.toFixed(0)} ms (Fingerprint rút gọn: ${fingerprint}).`
          );
          showToast(`Đã sinh cặp khóa RSA-${modulusLength}-bit.`);
        } catch (err) {
          el.genStatusBadge.className = "badge badge-danger";
          el.genStatusBadge.textContent = "Lỗi sinh khóa";
          appendLog("danger", "Lỗi sinh khóa", err && err.message ? err.message : String(err));
          showToast("Không thể sinh cặp khóa RSA.");
        } finally {
          el.generateBtnContent.textContent = "Sinh cặp khóa mới";
          setBusy(false);
        }
      }

      async function handleVerifyKeyPair() {
        const pubPem = el.publicKeyTextarea.value.trim();
        const privPem = el.privateKeyTextarea.value.trim();

        if (!pubPem || !privPem) {
          el.verifyResultBox.style.display = "block";
          el.verifyResultBox.className = "alert-box alert-warning";
          el.verifyResultBox.textContent = "Vui lòng cung cấp đầy đủ cả Public Key và Private Key để kiểm tra sự tương thích.";
          return;
        }

        setBusy(true);
        const t0 = performance.now();
        try {
          const pubKey = await importPublicKeyFromPem(pubPem);
          const privKey = await importPrivateKeyFromPem(privPem);

          // Mã hóa thử một khối probe ngẫu nhiên 32 byte bằng Public Key rồi giải mã bằng Private Key
          const probe = crypto.getRandomValues(new Uint8Array(32));
          const cipherProbe = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pubKey, probe);
          const plainProbeBuf = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, privKey, cipherProbe);
          const plainProbe = new Uint8Array(plainProbeBuf);

          let matched = plainProbe.length === probe.length;
          if (matched) {
            for (let i = 0; i < probe.length; i++) {
              if (probe[i] !== plainProbe[i]) {
                matched = false;
                break;
              }
            }
          }

          const spki = await crypto.subtle.exportKey("spki", pubKey);
          const fp = await computeSpkiFingerprint(spki);
          const ms = (performance.now() - t0).toFixed(1);

          el.verifyResultBox.style.display = "block";
          if (matched) {
            el.verifyResultBox.className = "alert-box alert-success";
            el.verifyResultBox.innerHTML =
              `<strong>Khớp cặp khóa thành công!</strong> Public Key và Private Key thuộc cùng một cặp RSA-OAEP hợp lệ (kiểm tra vòng lặp trong ${ms} ms, Fingerprint: <code class="mono">${fp}</code>).`;
            appendLog("success", "Kiểm tra cặp khóa", `Public Key và Private Key khớp nhau (${ms} ms).`);
          } else {
            el.verifyResultBox.className = "alert-box alert-danger";
            el.verifyResultBox.innerHTML =
              `<strong>Không khớp!</strong> Dữ liệu giải mã thử không trùng khớp với dữ liệu gốc.`;
            appendLog("warning", "Kiểm tra cặp khóa", "Dữ liệu kiểm tra không khớp.");
          }
        } catch (err) {
          el.verifyResultBox.style.display = "block";
          el.verifyResultBox.className = "alert-box alert-danger";
          el.verifyResultBox.innerHTML =
            `<strong>Kiểm tra thất bại:</strong> ${escapeHtml(err && err.message ? err.message : "Khóa không hợp lệ hoặc hai khóa không cùng một cặp.")}`;
          appendLog("danger", "Kiểm tra cặp khóa lỗi", err && err.message ? err.message : String(err));
        } finally {
          setBusy(false);
        }
      }

      function escapeHtml(str) {
        return String(str)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;");
      }

      /* -------------------------------------------------------------------
         7. SAO CHÉP, TẢI XUỐNG & NẠP FILE KHÓA PEM
         ------------------------------------------------------------------- */
      function copyTextLegacySafe(text, label) {
        if (!text) return;
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        document.body.appendChild(ta);
        ta.select();
        let ok = false;
        try {
          ok = document.execCommand("copy");
        } catch {
          ok = false;
        }
        document.body.removeChild(ta);

        if (ok) {
          showToast(`Đã sao chép ${label}.`);
          appendLog("info", "Sao chép khóa", `Đã copy ${label} vào clipboard.`);
        } else {
          showToast(`Không thể tự động sao chép ${label}, hãy copy thủ công từ ô văn bản.`);
        }
      }

      function downloadTextFile(content, filename) {
        if (!content) return;
        const blob = new Blob([content], { type: "application/x-pem-file;charset=utf-8" });
        triggerBlobDownload(blob, filename);
        appendLog("info", "Xuất file khóa", `Đã tải xuống ${filename}.`);
      }

      function triggerBlobDownload(blob, filename) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(() => URL.revokeObjectURL(url), 1500);
      }

      function bindKeyFileUpload(inputEl, targetTextarea, keyLabel) {
        inputEl.addEventListener("change", async (e) => {
          const file = e.target.files && e.target.files[0];
          e.target.value = "";
          if (!file) return;
          try {
            const text = await file.text();
            targetTextarea.value = text.trim();
            refreshKeyBadges();
            appendLog("info", `Nạp ${keyLabel}`, `Đã đọc file "${sanitizeFilename(file.name)}" (${formatBytes(file.size)}).`);
            showToast(`Đã nạp ${keyLabel} từ file.`);
          } catch {
            showToast(`Không thể đọc file ${keyLabel}.`);
          }
        });
      }

      /* -------------------------------------------------------------------
         8. MÃ HÓA FILE LAI (HYBRID: AES-256-GCM + RSA-OAEP)
         ------------------------------------------------------------------- */
      function setSelectedEncryptFile(file) {
        state.encFile = file || null;
        state.encOutputBlob = null;
        state.encOutputFilename = null;
        el.downloadEncBtn.style.display = "none";
        el.encResultBox.style.display = "none";
        hideProgress("enc");

        if (!file) {
          el.encSelectedFileInfo.style.display = "none";
          el.encStatusBadge.className = "badge badge-neutral";
          el.encStatusBadge.textContent = "Chờ chọn file";
          updateActionButtons();
          return;
        }

        el.encSelectedFileInfo.style.display = "block";
        el.encSelectedFileInfo.className = "alert-box alert-info";
        el.encSelectedFileInfo.innerHTML =
          `<strong>File đã chọn:</strong> ${escapeHtml(file.name)} · <strong>Dung lượng:</strong> ${formatBytes(file.size)} · <strong>MIME:</strong> ${escapeHtml(file.type || "application/octet-stream")}`;
        el.encStatusBadge.className = "badge badge-neutral";
        el.encStatusBadge.textContent = "Sẵn sàng mã hóa";
        updateActionButtons();
      }

      async function handleEncryptFile() {
        if (!state.encFile) return;
        const pubPem = el.publicKeyTextarea.value.trim();
        if (!pubPem) {
          showToast("Vui lòng cung cấp Public Key trước khi mã hóa.");
          return;
        }

        setBusy(true);
        el.downloadEncBtn.style.display = "none";
        el.encResultBox.style.display = "none";
        el.encStatusBadge.className = "badge badge-warning";
        el.encStatusBadge.textContent = "Đang mã hóa...";
        el.encryptBtnText.innerHTML = '<span class="spinner"></span> Đang mã hóa...';

        const t0 = performance.now();
        try {
          setProgress("enc", 12, "Đang nạp RSA-OAEP Public Key...");
          const rsaPublicKey = await importPublicKeyFromPem(pubPem);

          setProgress("enc", 28, "Đang đọc dữ liệu file vào bộ nhớ...");
          const plainBuffer = await state.encFile.arrayBuffer();

          setProgress("enc", 45, "Đang sinh khóa phiên AES-256-GCM ngẫu nhiên...");
          const aesKey = await crypto.subtle.generateKey(
            { name: "AES-GCM", length: AES_KEY_LENGTH },
            true, // extractable để bọc khóa AES bằng RSA-OAEP
            ["encrypt", "decrypt"]
          );

          const rawAesKeyBuffer = await crypto.subtle.exportKey("raw", aesKey);
          const iv = crypto.getRandomValues(new Uint8Array(AES_IV_LENGTH));

          setProgress("enc", 62, "Đang mã hóa nội dung file bằng AES-256-GCM...");
          const aesCipherBuffer = await crypto.subtle.encrypt(
            { name: "AES-GCM", iv: iv },
            aesKey,
            plainBuffer
          );

          setProgress("enc", 78, "Đang mã hóa khóa AES-256 bằng RSA-OAEP...");
          const wrappedAesKeyBuffer = await crypto.subtle.encrypt(
            { name: "RSA-OAEP" },
            rsaPublicKey,
            rawAesKeyBuffer
          );

          // Ghi đè vùng nhớ tạm chứa raw AES key ngay sau khi đã wrap
          new Uint8Array(rawAesKeyBuffer).fill(0);

          setProgress("enc", 90, "Đang đóng gói container nhị phân .enc...");
          const stripMeta = Boolean(el.stripMetadataCheckbox.checked);
          const metadataObj = {
            v: 1,
            alg: "RSA-OAEP-SHA256+AES-256-GCM",
            stripped: stripMeta,
            name: stripMeta ? null : state.encFile.name,
            type: stripMeta ? "application/octet-stream" : (state.encFile.type || "application/octet-stream"),
            origSize: state.encFile.size
          };

          const metaBytes = new TextEncoder().encode(JSON.stringify(metadataObj));
          const wrappedKeyBytes = new Uint8Array(wrappedAesKeyBuffer);
          const aesCipherBytes = new Uint8Array(aesCipherBuffer);

          // Tính tổng kích thước container:
          // 7 (magic) + 4 (metaLen) + metaBytes.length + 4 (wrappedLen) + wrappedKeyBytes.length + 12 (iv) + aesCipherBytes.length
          const totalSize =
            MAGIC_BYTES.length +
            4 +
            metaBytes.length +
            4 +
            wrappedKeyBytes.length +
            AES_IV_LENGTH +
            aesCipherBytes.length;

          const outBuffer = new ArrayBuffer(totalSize);
          const outView = new DataView(outBuffer);
          const outBytes = new Uint8Array(outBuffer);

          let offset = 0;
          outBytes.set(MAGIC_BYTES, offset);
          offset += MAGIC_BYTES.length;

          outView.setUint32(offset, metaBytes.length, false);
          offset += 4;

          outBytes.set(metaBytes, offset);
          offset += metaBytes.length;

          outView.setUint32(offset, wrappedKeyBytes.length, false);
          offset += 4;

          outBytes.set(wrappedKeyBytes, offset);
          offset += wrappedKeyBytes.length;

          outBytes.set(iv, offset);
          offset += AES_IV_LENGTH;

          outBytes.set(aesCipherBytes, offset);

          const outBlob = new Blob([outBytes], { type: "application/octet-stream" });
          const safeBase = sanitizeFilename(state.encFile.name, "du-lieu").replace(/\.enc$/i, "");
          const outFilename = `${safeBase}.enc`;

          state.encOutputBlob = outBlob;
          state.encOutputFilename = outFilename;

          const elapsedMs = performance.now() - t0;
          setProgress("enc", 100, "Hoàn tất mã hóa!");

          el.encStatusBadge.className = "badge badge-success";
          el.encStatusBadge.textContent = "Đã mã hóa xong";
          el.downloadEncBtn.style.display = "inline-flex";

          el.encResultBox.style.display = "block";
          el.encResultBox.innerHTML = `
            <div class="alert-box alert-success">
              <strong>Mã hóa thành công!</strong> Gói đầu ra <code class="mono">${escapeHtml(outFilename)}</code> đã sẵn sàng tải về.
            </div>
            <div class="meta-grid">
              <div class="meta-cell">
                <div class="meta-label">File gốc</div>
                <div class="meta-value">${formatBytes(state.encFile.size)}</div>
              </div>
              <div class="meta-cell">
                <div class="meta-label">File .enc</div>
                <div class="meta-value">${formatBytes(outBlob.size)}</div>
              </div>
              <div class="meta-cell">
                <div class="meta-label">Thời gian</div>
                <div class="meta-value">${elapsedMs.toFixed(1)} ms</div>
              </div>
              <div class="meta-cell">
                <div class="meta-label">Metadata tên file</div>
                <div class="meta-value">${stripMeta ? "Đã ẩn" : "Giữ nguyên"}</div>
              </div>
            </div>
          `;

          appendLog(
            "success",
            "Mã hóa file",
            `"${sanitizeFilename(state.encFile.name)}" (${formatBytes(state.encFile.size)}) -> "${outFilename}" (${formatBytes(outBlob.size)}) trong ${elapsedMs.toFixed(1)} ms.`
          );
          showToast("Mã hóa file thành công.");
        } catch (err) {
          hideProgress("enc");
          el.encStatusBadge.className = "badge badge-danger";
          el.encStatusBadge.textContent = "Lỗi mã hóa";
          el.encResultBox.style.display = "block";
          el.encResultBox.innerHTML = `
            <div class="alert-box alert-danger">
              <strong>Không thể mã hóa file:</strong> ${escapeHtml(err && err.message ? err.message : String(err))}
            </div>
          `;
          appendLog("danger", "Lỗi mã hóa file", err && err.message ? err.message : String(err));
          showToast("Lỗi khi mã hóa file.");
        } finally {
          el.encryptBtnText.textContent = "Mã hóa file ngay";
          setBusy(false);
        }
      }

      /* -------------------------------------------------------------------
         9. GIẢI MÃ FILE LAI (HYBRID: RSA-OAEP + AES-256-GCM)
         ------------------------------------------------------------------- */
      function setSelectedDecryptFile(file) {
        state.decFile = file || null;
        state.decOutputBlob = null;
        state.decOutputFilename = null;
        el.downloadDecBtn.style.display = "none";
        el.decResultBox.style.display = "none";
        hideProgress("dec");

        if (!file) {
          el.decSelectedFileInfo.style.display = "none";
          el.decStatusBadge.className = "badge badge-neutral";
          el.decStatusBadge.textContent = "Chờ file .enc";
          updateActionButtons();
          return;
        }

        el.decSelectedFileInfo.style.display = "block";
        el.decSelectedFileInfo.className = "alert-box alert-info";
        el.decSelectedFileInfo.innerHTML =
          `<strong>File .enc đã chọn:</strong> ${escapeHtml(file.name)} · <strong>Dung lượng:</strong> ${formatBytes(file.size)}`;
        el.decStatusBadge.className = "badge badge-neutral";
        el.decStatusBadge.textContent = "Sẵn sàng giải mã";
        updateActionButtons();
      }

      function parseEncryptedContainer(arrayBuffer) {
        const minHeaderSize = MAGIC_BYTES.length + 4 + 2 + 4 + 1 + AES_IV_LENGTH + 16; // tối thiểu có tag GCM 16B
        if (arrayBuffer.byteLength < minHeaderSize) {
          throw new Error("File quá ngắn hoặc không đúng định dạng container .enc (HYBRSA1).");
        }

        const view = new DataView(arrayBuffer);
        const bytes = new Uint8Array(arrayBuffer);

        for (let i = 0; i < MAGIC_BYTES.length; i++) {
          if (bytes[i] !== MAGIC_BYTES[i]) {
            throw new Error("Thiếu header hợp lệ 'HYBRSA1'. File không phải định dạng .enc của ứng dụng hoặc đã bị hỏng.");
          }
        }

        let offset = MAGIC_BYTES.length;
        const metaLen = view.getUint32(offset, false);
        offset += 4;

        if (metaLen === 0 || metaLen > MAX_REASONABLE_META_BYTES || offset + metaLen + 4 > bytes.length) {
          throw new Error("Độ dài metadata trong file .enc không hợp lệ hoặc file đã bị cắt cụt.");
        }

        let metadata = {};
        try {
          const metaJson = new TextDecoder().decode(bytes.subarray(offset, offset + metaLen));
          metadata = JSON.parse(metaJson);
        } catch {
          throw new Error("Không thể phân tích metadata JSON bên trong file .enc.");
        }
        offset += metaLen;

        const wrappedLen = view.getUint32(offset, false);
        offset += 4;

        if (wrappedLen === 0 || offset + wrappedLen + AES_IV_LENGTH + 16 > bytes.length) {
          throw new Error("Độ dài khóa AES bọc RSA không hợp lệ hoặc dữ liệu bị thiếu.");
        }

        const wrappedKeyBytes = bytes.slice(offset, offset + wrappedLen);
        offset += wrappedLen;

        const ivBytes = bytes.slice(offset, offset + AES_IV_LENGTH);
        offset += AES_IV_LENGTH;

        const cipherBytes = bytes.slice(offset);

        return {
          metadata,
          wrappedKeyBuffer: wrappedKeyBytes.buffer,
          iv: ivBytes,
          cipherBuffer: cipherBytes.buffer
        };
      }

      async function handleDecryptFile() {
        if (!state.decFile) return;
        const privPem = el.privateKeyTextarea.value.trim();
        if (!privPem) {
          showToast("Vui lòng cung cấp Private Key trước khi giải mã.");
          return;
        }

        setBusy(true);
        el.downloadDecBtn.style.display = "none";
        el.decResultBox.style.display = "none";
        el.decStatusBadge.className = "badge badge-warning";
        el.decStatusBadge.textContent = "Đang giải mã...";
        el.decryptBtnText.innerHTML = '<span class="spinner"></span> Đang giải mã...';

        const t0 = performance.now();
        try {
          setProgress("dec", 15, "Đang nạp RSA-OAEP Private Key...");
          const rsaPrivateKey = await importPrivateKeyFromPem(privPem);

          setProgress("dec", 35, "Đang đọc và kiểm tra cấu trúc container .enc...");
          const encBuffer = await state.decFile.arrayBuffer();
          const parsed = parseEncryptedContainer(encBuffer);

          setProgress("dec", 58, "Đang mở khóa AES-256 bằng RSA-OAEP Private Key...");
          let rawAesKeyBuffer;
          try {
            rawAesKeyBuffer = await crypto.subtle.decrypt(
              { name: "RSA-OAEP" },
              rsaPrivateKey,
              parsed.wrappedKeyBuffer
            );
          } catch {
            throw new Error("Không thể mở khóa AES bằng Private Key này (có thể sai Private Key hoặc khóa AES đã bị can thiệp).");
          }

          const aesKey = await crypto.subtle.importKey(
            "raw",
            rawAesKeyBuffer,
            { name: "AES-GCM", length: AES_KEY_LENGTH },
            false,
            ["decrypt"]
          );
          new Uint8Array(rawAesKeyBuffer).fill(0);

          setProgress("dec", 82, "Đang giải mã và xác thực toàn vẹn AES-256-GCM...");
          let plainBuffer;
          try {
            plainBuffer = await crypto.subtle.decrypt(
              { name: "AES-GCM", iv: parsed.iv },
              aesKey,
              parsed.cipherBuffer
            );
          } catch {
            throw new Error("Xác thực AES-GCM thất bại: dữ liệu file hoặc IV đã bị chỉnh sửa/hỏng.");
          }

          const mimeType =
            parsed.metadata && typeof parsed.metadata.type === "string" && parsed.metadata.type.trim()
              ? parsed.metadata.type.trim()
              : "application/octet-stream";

          const fallbackName = sanitizeFilename(state.decFile.name, "file.enc").replace(/\.enc$/i, "") || "file-da-giai-ma";
          const restoredName =
            parsed.metadata && !parsed.metadata.stripped && parsed.metadata.name
              ? sanitizeFilename(parsed.metadata.name, fallbackName)
              : fallbackName;

          const outBlob = new Blob([plainBuffer], { type: mimeType });
          state.decOutputBlob = outBlob;
          state.decOutputFilename = restoredName;

          const elapsedMs = performance.now() - t0;
          setProgress("dec", 100, "Giải mã thành công!");

          el.decStatusBadge.className = "badge badge-success";
          el.decStatusBadge.textContent = "Đã giải mã xong";
          el.downloadDecBtn.style.display = "inline-flex";

          el.decResultBox.style.display = "block";
          el.decResultBox.innerHTML = `
            <div class="alert-box alert-success">
              <strong>Giải mã &amp; xác thực GCM thành công!</strong> File khôi phục: <code class="mono">${escapeHtml(restoredName)}</code>.
            </div>
            <div class="meta-grid">
              <div class="meta-cell">
                <div class="meta-label">Tên file xuất</div>
                <div class="meta-value">${escapeHtml(restoredName)}</div>
              </div>
              <div class="meta-cell">
                <div class="meta-label">Dung lượng gốc</div>
                <div class="meta-value">${formatBytes(outBlob.size)}</div>
              </div>
              <div class="meta-cell">
                <div class="meta-label">Thời gian</div>
                <div class="meta-value">${elapsedMs.toFixed(1)} ms</div>
              </div>
              <div class="meta-cell">
                <div class="meta-label">Loại MIME</div>
                <div class="meta-value">${escapeHtml(mimeType)}</div>
              </div>
            </div>
          `;

          appendLog(
            "success",
            "Giải mã file",
            `"${sanitizeFilename(state.decFile.name)}" -> "${restoredName}" (${formatBytes(outBlob.size)}) trong ${elapsedMs.toFixed(1)} ms.`
          );
          showToast("Giải mã file thành công.");
        } catch (err) {
          hideProgress("dec");
          el.decStatusBadge.className = "badge badge-danger";
          el.decStatusBadge.textContent = "Lỗi giải mã";
          el.decResultBox.style.display = "block";
          el.decResultBox.innerHTML = `
            <div class="alert-box alert-danger">
              <strong>Giải mã thất bại:</strong> ${escapeHtml(err && err.message ? err.message : String(err))}
            </div>
          `;
          appendLog("danger", "Lỗi giải mã file", err && err.message ? err.message : String(err));
          showToast("Giải mã thất bại — kiểm tra lại khóa hoặc file .enc.");
        } finally {
          el.decryptBtnText.textContent = "Giải mã file ngay";
          setBusy(false);
        }
      }

      /* -------------------------------------------------------------------
         10. XÓA SẠCH BỘ NHỚ PHIÊN (WIPE MEMORY) & CHUYỂN GIAO DIỆN
         ------------------------------------------------------------------- */
      function wipeSessionMemory() {
        el.publicKeyTextarea.value = "";
        el.privateKeyTextarea.value = "";
        el.encryptFileInput.value = "";
        el.decryptFileInput.value = "";
        el.stripMetadataCheckbox.checked = false;

        state.lastFingerprint = null;
        state.encFile = null;
        state.encOutputBlob = null;
        state.encOutputFilename = null;
        state.decFile = null;
        state.decOutputBlob = null;
        state.decOutputFilename = null;

        el.genStatusBadge.className = "badge badge-neutral";
        el.genStatusBadge.textContent = "Chưa sinh khóa";
        el.genMetrics.style.display = "none";
        el.metaKeyBits.textContent = "—";
        el.metaGenTime.textContent = "—";
        el.metaFingerprint.textContent = "—";

        el.verifyResultBox.style.display = "none";
        el.encSelectedFileInfo.style.display = "none";
        el.encStatusBadge.className = "badge badge-neutral";
        el.encStatusBadge.textContent = "Chờ chọn file";
        el.downloadEncBtn.style.display = "none";
        el.encResultBox.style.display = "none";
        hideProgress("enc");

        el.decSelectedFileInfo.style.display = "none";
        el.decStatusBadge.className = "badge badge-neutral";
        el.decStatusBadge.textContent = "Chờ file .enc";
        el.downloadDecBtn.style.display = "none";
        el.decResultBox.style.display = "none";
        hideProgress("dec");

        refreshKeyBadges();
        appendLog("warning", "Làm sạch bộ nhớ", "Đã xóa sạch khóa, file đang chọn và kết quả tạm trong RAM phiên.");
        showToast("Đã xóa sạch dữ liệu trong bộ nhớ phiên.");
      }

      function applyTheme(mode) {
        state.themeMode = mode;
        const root = document.documentElement;
        if (mode === "auto") {
          root.removeAttribute("data-theme");
          el.themeIcon.textContent = "◐";
          el.themeLabel.textContent = "Giao diện: Tự động";
        } else if (mode === "dark") {
          root.setAttribute("data-theme", "dark");
          el.themeIcon.textContent = "☾";
          el.themeLabel.textContent = "Giao diện: Tối";
        } else {
          root.setAttribute("data-theme", "light");
          el.themeIcon.textContent = "☀";
          el.themeLabel.textContent = "Giao diện: Sáng";
        }
      }

      function cycleTheme() {
        const order = ["auto", "light", "dark"];
        const next = order[(order.indexOf(state.themeMode) + 1) % order.length];
        applyTheme(next);
        showToast(`Đã chuyển sang chế độ ${el.themeLabel.textContent.replace("Giao diện: ", "")}.`);
      }

      /* -------------------------------------------------------------------
         11. ĐĂNG KÝ SỰ KIỆN & KHỞI TẠO
         ------------------------------------------------------------------- */
      function setupDropzone(dropzoneEl, inputEl, onFileChosen) {
        ["dragenter", "dragover"].forEach((evtName) => {
          dropzoneEl.addEventListener(evtName, (e) => {
            e.preventDefault();
            e.stopPropagation();
            dropzoneEl.classList.add("drag-over");
          });
        });

        ["dragleave", "drop"].forEach((evtName) => {
          dropzoneEl.addEventListener(evtName, (e) => {
            e.preventDefault();
            e.stopPropagation();
            dropzoneEl.classList.remove("drag-over");
          });
        });

        dropzoneEl.addEventListener("drop", (e) => {
          const files = e.dataTransfer && e.dataTransfer.files;
          if (files && files.length > 0) {
            onFileChosen(files[0]);
          }
        });

        inputEl.addEventListener("change", (e) => {
          const files = e.target.files;
          if (files && files.length > 0) {
            onFileChosen(files[0]);
          }
        });
      }

      function init() {
        // Kiểm tra Web Crypto API
        if (window.crypto && window.crypto.subtle) {
          el.cryptoSupportBadge.className = "badge badge-success";
          el.cryptoSupportBadge.textContent = "Web Crypto API sẵn sàng";
        } else {
          el.cryptoSupportBadge.className = "badge badge-danger";
          el.cryptoSupportBadge.textContent = "Không khả dụng (cần HTTPS / localhost)";
          el.generateKeysBtn.disabled = true;
        }

        updateKeyLengthHint();
        refreshKeyBadges();

        el.themeToggleBtn.addEventListener("click", cycleTheme);
        el.wipeAllBtn.addEventListener("click", wipeSessionMemory);

        el.keyLengthSelect.addEventListener("change", updateKeyLengthHint);
        el.generateKeysBtn.addEventListener("click", handleGenerateKeys);
        el.verifyPairBtn.addEventListener("click", handleVerifyKeyPair);

        el.publicKeyTextarea.addEventListener("input", refreshKeyBadges);
        el.privateKeyTextarea.addEventListener("input", refreshKeyBadges);

        bindKeyFileUpload(el.uploadPubKeyInput, el.publicKeyTextarea, "Public Key");
        bindKeyFileUpload(el.uploadPrivKeyInput, el.privateKeyTextarea, "Private Key");

        el.copyPubKeyBtn.addEventListener("click", () => {
          copyTextLegacySafe(el.publicKeyTextarea.value.trim(), "Public Key");
        });
        el.copyPrivKeyBtn.addEventListener("click", () => {
          copyTextLegacySafe(el.privateKeyTextarea.value.trim(), "Private Key");
        });

        el.downloadPubKeyBtn.addEventListener("click", () => {
          const bits = state.keyBits || 2048;
          downloadTextFile(el.publicKeyTextarea.value.trim(), `public-key-${bits}.pem`);
        });
        el.downloadPrivKeyBtn.addEventListener("click", () => {
          const bits = state.keyBits || 2048;
          downloadTextFile(el.privateKeyTextarea.value.trim(), `private-key-${bits}.pem`);
        });

        el.clearPubKeyBtn.addEventListener("click", () => {
          el.publicKeyTextarea.value = "";
          el.verifyResultBox.style.display = "none";
          refreshKeyBadges();
        });
        el.clearPrivKeyBtn.addEventListener("click", () => {
          el.privateKeyTextarea.value = "";
          el.verifyResultBox.style.display = "none";
          refreshKeyBadges();
        });

        setupDropzone(el.encDropzone, el.encryptFileInput, setSelectedEncryptFile);
        el.encryptBtn.addEventListener("click", handleEncryptFile);
        el.downloadEncBtn.addEventListener("click", () => {
          if (state.encOutputBlob && state.encOutputFilename) {
            triggerBlobDownload(state.encOutputBlob, state.encOutputFilename);
            appendLog("info", "Tải file .enc", `Đã tải xuống "${state.encOutputFilename}".`);
          }
        });

        setupDropzone(el.decDropzone, el.decryptFileInput, setSelectedDecryptFile);
        el.decryptBtn.addEventListener("click", handleDecryptFile);
        el.downloadDecBtn.addEventListener("click", () => {
          if (state.decOutputBlob && state.decOutputFilename) {
            triggerBlobDownload(state.decOutputBlob, state.decOutputFilename);
            appendLog("info", "Tải file giải mã", `Đã tải xuống "${state.decOutputFilename}".`);
          }
        });

        el.clearLogBtn.addEventListener("click", () => {
          el.activityLogList.innerHTML = "";
          appendLog("info", "Nhật ký", "Đã xóa lịch sử nhật ký trước đó.");
        });

        // Chủ động dọn dẹp tham chiếu Blob URL/dữ liệu khi rời trang
        window.addEventListener("pagehide", () => {
          state.encOutputBlob = null;
          state.decOutputBlob = null;
        });

        appendLog(
          "info",
          "Khởi tạo phiên",
          "Ứng dụng mã hóa lai RSA-OAEP (SHA-256) + AES-256-GCM đã sẵn sàng. Mọi xử lý đều nằm trong RAM trình duyệt."
        );
      }

      if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", init);
      } else {
        init();
      }
    })();