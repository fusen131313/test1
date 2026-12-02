/**
 * IP別自動振り分け＆直近1週間限定・高速検証エンジン
 * - 関数名固定: fetchLiveCTDomainsFromIP
 * - テレアポリスト（新規HP）が取得できないIPサブネットの自動学習・除外機能付き
 * - Cloudflare等の共用CDN帯域の自動スキップ
 * - 多重起動防止（LockService + タイムスタンプ管理）
 * - HTTPダウングレード・SSL警告・海外サイト・個人ブログの厳格除外
 */
function fetchLiveCTDomainsFromIP() {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(3000)) {
    Logger.log("[スキップ] 別のプロセスがロックを保持しているため終了します。");
    return;
  }

  const startTime = new Date().getTime();
  const spreadsheet = SpreadsheetApp.getActiveSpreadsheet();
  const scriptProperties = PropertiesService.getScriptProperties();

  try {
    // 二重起動防止
    const runningSinceStr = scriptProperties.getProperty("IS_RUNNING_SINCE");
    if (runningSinceStr) {
      const runningSince = parseInt(runningSinceStr, 10);
      if (!isNaN(runningSince) && (startTime - runningSince) < 330000) {
        Logger.log("[スキップ] 別トリガーが現在稼働中のため重複実行を回避しました。");
        return;
      }
    }
    scriptProperties.setProperty("IS_RUNNING_SINCE", startTime.toString());

    const targetIps = getTargetIpList(spreadsheet);
    if (targetIps.length === 0) {
      Logger.log("[エラー] 対象の IP アドレスが指定されていません。");
      return;
    }

    // 連続0件IPの記録データ（学習型ブラックリスト）を読み込み
    const zeroHitStatsStr = scriptProperties.getProperty("IP_ZERO_HIT_STATS");
    const zeroHitStats = zeroHitStatsStr ? JSON.parse(zeroHitStatsStr) : {};
    const MAX_CONSECUTIVE_ZERO = 3; // 3回連続で有効HPが0件のIPサブネットは探索対象から自動除外

    const targetPrefixSet = new Set();
    const targetPrefixMap = {};

    targetIps.forEach(item => {
      const prefix = getIpPrefix(item.ip);
      if (prefix && !isNonTargetCdnPrefix(prefix)) {
        targetPrefixSet.add(prefix);
        if (!targetPrefixMap[prefix]) {
          targetPrefixMap[prefix] = item.name;
        }
      }
    });

    const savedIndexStr = scriptProperties.getProperty("LAST_PROCESSED_IP_INDEX");
    let startIndex = savedIndexStr ? parseInt(savedIndexStr, 10) : 0;
    if (isNaN(startIndex) || startIndex >= targetIps.length) {
      startIndex = 0;
    }

    Logger.log(`[開始] 監視対象 IP 数: ${targetIps.length} 件 (再開位置: ${startIndex + 1}件目から)`);

    let targetSheet = spreadsheet.getSheetByName("新着ドメイン") || spreadsheet.insertSheet("新着ドメイン");
    let otherSheet = spreadsheet.getSheetByName("検証用出力") || spreadsheet.insertSheet("検証用出力");

    const getRealLastRow = (sheet) => {
      const lastRow = sheet.getLastRow();
      if (lastRow === 0) return 0;
      const aValues = sheet.getRange(1, 1, lastRow, 1).getValues();
      for (let i = aValues.length - 1; i >= 0; i--) {
        if (aValues[i][0] !== "" && aValues[i][0] !== null && aValues[i][0] !== undefined) {
          return i + 1;
        }
      }
      return 0;
    };

    const existingTargetDomains = getExistingDomainsNormalized(targetSheet, getRealLastRow(targetSheet));
    const existingOtherDomains = getExistingDomainsNormalized(otherSheet, getRealLastRow(otherSheet));

    let totalAddedTarget = 0;
    let totalAddedOther = 0;
    let isInterrupted = false;

    const searchedPrefixes = new Set();
    const TIME_LIMIT_MS = 240000; // 4分（240秒）で安全停止

    for (let i = startIndex; i < targetIps.length; i++) {
      if (new Date().getTime() - startTime > TIME_LIMIT_MS) {
        Logger.log(`[安全一時停止] 4分経過のため中断。次回は ${i + 1} 件目の IP から再開します。`);
        scriptProperties.setProperty("LAST_PROCESSED_IP_INDEX", i.toString());
        isInterrupted = true;
        break;
      }

      const item = targetIps[i];
      const targetIp = item.ip;
      if (!targetIp) continue;

      const targetPrefix = getIpPrefix(targetIp);
      if (!targetPrefix || searchedPrefixes.has(targetPrefix)) continue;
      searchedPrefixes.add(targetPrefix);

      // 1. Cloudflare等の共用CDN帯域は新規HP特定不可・タイムアウト原因のため即除外
      if (isNonTargetCdnPrefix(targetPrefix)) {
        Logger.log(`[自動除外: 共用CDN帯域] ${targetPrefix}.0/24 (${item.name}) はテレアポリスト対象外のためスキップ`);
        continue;
      }

      // 2. 過去に3回連続で有効HPが0件だった不毛IPは自動除外
      if ((zeroHitStats[targetPrefix] || 0) >= MAX_CONSECUTIVE_ZERO) {
        Logger.log(`[自動除外: 取得実績なし] ${targetPrefix}.0/24 (${item.name}) は有効HPが取得できないIPのためスキップ`);
        continue;
      }

      Logger.log(`[処理中 ${i + 1}/${targetIps.length}] サブネット範囲: ${targetPrefix}.0/24 (${item.name})...`);

      const candidates = fetchRecentDomainsDeepSearchByPrefix(targetPrefix, 7, startTime, TIME_LIMIT_MS);
      if (candidates.length === 0) {
        // 候補自体が0件の場合もカウント加算
        zeroHitStats[targetPrefix] = (zeroHitStats[targetPrefix] || 0) + 1;
        continue;
      }

      const uninspectedCandidates = [];
      const currentBatchKeys = new Set();

      candidates.forEach(c => {
        const normKey = normalizeDomainKey(c.domain);
        if (!normKey) return;
        if (!existingTargetDomains.has(normKey) && !existingOtherDomains.has(normKey) && !currentBatchKeys.has(normKey)) {
          currentBatchKeys.add(normKey);
          uninspectedCandidates.push(c);
        }
      });

      if (uninspectedCandidates.length === 0) continue;

      const cappedCandidates = uninspectedCandidates.slice(0, 150);

      // A. 並列DNS名前解決
      const domainIpMap = resolveDomainIpsParallel(cappedCandidates.map(c => c.domain), startTime, TIME_LIMIT_MS);

      // B. IP振り分け
      const toValidateTarget = [];
      const toValidateOther = [];

      cappedCandidates.forEach(candidate => {
        const resolvedIp = domainIpMap[candidate.domain] || targetIp;
        const resolvedPrefix = getIpPrefix(resolvedIp);

        if (resolvedPrefix && targetPrefixSet.has(resolvedPrefix)) {
          toValidateTarget.push({
            candidate: candidate,
            resolvedIp: resolvedIp,
            label: targetPrefixMap[resolvedPrefix] || item.name
          });
        } else {
          toValidateOther.push({
            candidate: candidate,
            resolvedIp: resolvedIp
          });
        }
      });

      // C. 厳格検証（SSL警告・海外・ブログ除外）
      const targetNewRows = [];
      const otherNewRows = [];

      if (toValidateTarget.length > 0 && (new Date().getTime() - startTime <= TIME_LIMIT_MS)) {
        const liveStatus = validateSitesSafelyParallel(toValidateTarget.map(item => item.candidate.domain), startTime, TIME_LIMIT_MS);
        toValidateTarget.forEach((item, idx) => {
          if (liveStatus[idx] === true) {
            const normKey = normalizeDomainKey(item.candidate.domain);
            if (!existingTargetDomains.has(normKey)) {
              targetNewRows.push([item.candidate.domain, `${item.resolvedIp} (${item.label})`, item.candidate.date || "-", false, false]);
              existingTargetDomains.add(normKey);
            }
          }
        });
      }

      if (toValidateOther.length > 0 && (new Date().getTime() - startTime <= TIME_LIMIT_MS)) {
        const liveStatusOther = validateSitesSafelyParallel(toValidateOther.map(item => item.candidate.domain), startTime, TIME_LIMIT_MS);
        toValidateOther.forEach((item, idx) => {
          if (liveStatusOther[idx] === true) {
            const normKey = normalizeDomainKey(item.candidate.domain);
            if (!existingOtherDomains.has(normKey)) {
              otherNewRows.push([item.candidate.domain, item.resolvedIp, item.candidate.date || "-", false, false]);
              existingOtherDomains.add(normKey);
            }
          }
        });
      }

      // D. 取得実績の学習更新（1件でも取れたらリセット、0件ならカウント加算）
      if (targetNewRows.length > 0) {
        zeroHitStats[targetPrefix] = 0; // 有効IPとして維持
        appendRowsToSheet(targetSheet, targetNewRows, getRealLastRow(targetSheet));
        totalAddedTarget += targetNewRows.length;
        Logger.log(`   └ [新着ドメインシート] +${targetNewRows.length} 件追記`);
      } else {
        // 検証完了したのに有効HPが0件だった場合
        if (new Date().getTime() - startTime <= TIME_LIMIT_MS) {
          zeroHitStats[targetPrefix] = (zeroHitStats[targetPrefix] || 0) + 1;
          Logger.log(`   └ 有効HP 0件 (連続0件カウント: ${zeroHitStats[targetPrefix]}/${MAX_CONSECUTIVE_ZERO})`);
        }
      }

      if (otherNewRows.length > 0) {
        appendRowsToSheet(otherSheet, otherNewRows, getRealLastRow(otherSheet));
        totalAddedOther += otherNewRows.length;
        Logger.log(`   └ [検証用出力シート] +${otherNewRows.length} 件追記`);
      }

      // 4分超過時の安全中断（必ず次のIPへ進めて無限ループ防止）
      if (new Date().getTime() - startTime > TIME_LIMIT_MS) {
        const nextIdx = (i + 1 < targetIps.length) ? i + 1 : 0;
        Logger.log(`[安全一時停止] サブネット処理完了時点で4分経過。次回は ${nextIdx + 1} 件目から再開します。`);
        if (nextIdx === 0) {
          scriptProperties.deleteProperty("LAST_PROCESSED_IP_INDEX");
        } else {
          scriptProperties.setProperty("LAST_PROCESSED_IP_INDEX", nextIdx.toString());
        }
        isInterrupted = true;
        break;
      }

      Utilities.sleep(200);
    }

    // 学習した不毛IP統計を保存
    scriptProperties.setProperty("IP_ZERO_HIT_STATS", JSON.stringify(zeroHitStats));

    if (!isInterrupted) {
      scriptProperties.deleteProperty("LAST_PROCESSED_IP_INDEX");
      Logger.log(`[リセット] 全 IP の検証が完了したため、次回は1件目から実行します。`);
    }

    updateFilterRange(targetSheet, getRealLastRow(targetSheet));
    updateFilterRange(otherSheet, getRealLastRow(otherSheet));

    Logger.log(`【完了】本回結果 | 新着ドメイン: ${totalAddedTarget} 件 | 検証用出力: ${totalAddedOther} 件`);

  } finally {
    scriptProperties.deleteProperty("IS_RUNNING_SINCE");
    lock.releaseLock();
  }
}

/**
 * テレアポリスト（新規HP）が取得できない共用CDN・プロキシ帯域（Cloudflare等）を判定
 */
function isNonTargetCdnPrefix(prefix) {
  if (!prefix) return true;
  const parts = prefix.split('.').map(Number);
  if (parts.length !== 3) return true;
  const [a, b] = parts;

  // Cloudflare 代表的IPv4帯域（162.158-159 / 104.16-31 / 172.64-71 / 188.114 / 190.93 / 197.234 / 198.41）
  if (a === 162 && (b === 158 || b === 159)) return true;
  if (a === 104 && (b >= 16 && b <= 31)) return true;
  if (a === 172 && (b >= 64 && b <= 71)) return true;
  if (a === 188 && b === 114) return true;
  if (a === 190 && b === 93) return true;
  if (a === 197 && b === 234) return true;
  if (a === 198 && b === 41) return true;

  // Fastly / Akamai / CloudFront 等の海外共用エッジ帯域
  if (a === 151 && b === 101) return true; // Fastly
  if (a === 23 && (b >= 32 && b <= 67)) return true; // Akamai

  return false;
}

/**
 * 共通・厳格検証エンジン（バッチ単位の時間監視付き）
 */
function validateSitesSafelyParallel(domains, overallStartTime, maxTimeMs) {
  const results = new Array(domains.length).fill(false);
  const BATCH_SIZE = 15;
  const blogDomainPattern = /(^|\.)(blog|diary|note|ameblo|hatenablog|hatenadiary|livedoor|fc2|seesaa|jugem|cocolog-nifty|goo\.ne\.jp|rakuten\.co\.jp|exblog|wordpress\.com|blogspot\.com|tumblr\.com|wixsite\.com)(\.|$)/i;

  for (let i = 0; i < domains.length; i += BATCH_SIZE) {
    if (overallStartTime && maxTimeMs && (new Date().getTime() - overallStartTime > maxTimeMs)) {
      break;
    }

    const chunk = domains.slice(i, i + BATCH_SIZE);
    const validIndices = [];
    const requests = [];

    chunk.forEach((d, idx) => {
      if (!blogDomainPattern.test(d)) {
        validIndices.push(i + idx);
        requests.push({
          url: `https://${d}`,
          method: "get",
          muteHttpExceptions: true,
          followRedirects: false,
          validateHttpsCertificates: true,
          headers: {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",
            "Accept-Language": "ja,en-US;q=0.9,en;q=0.8"
          }
        });
      }
    });

    if (requests.length === 0) continue;

    let responses = [];
    try {
      responses = UrlFetchApp.fetchAll(requests);
    } catch (e) {
      responses = requests.map(req => {
        if (overallStartTime && maxTimeMs && (new Date().getTime() - overallStartTime > maxTimeMs)) return null;
        try {
          return UrlFetchApp.fetch(req.url, req);
        } catch (innerErr) {
          return null;
        }
      });
    }

    const redirectRequests = [];
    const redirectTargetIndices = [];

    responses.forEach((res, idx) => {
      const originalIndex = validIndices[idx];
      if (!res) return;

      const code = res.getResponseCode();

      if (code >= 300 && code < 400) {
        const headers = res.getAllHeaders();
        const location = headers["Location"] || headers["location"] || "";

        if (/^http:\/\//i.test(location)) {
          return;
        }

        if (/^https:\/\//i.test(location)) {
          redirectTargetIndices.push(originalIndex);
          redirectRequests.push({
            url: location,
            method: "get",
            muteHttpExceptions: true,
            followRedirects: true,
            validateHttpsCertificates: true,
            headers: {
              "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",
              "Accept-Language": "ja,en-US;q=0.9,en;q=0.8"
            }
          });
        }
        return;
      }

      if (code >= 200 && code < 300) {
        if (isStrictCorporateJapaneseSite(res)) {
          results[originalIndex] = true;
        }
      }
    });

    if (redirectRequests.length > 0 && (!overallStartTime || !maxTimeMs || (new Date().getTime() - overallStartTime <= maxTimeMs))) {
      let redResponses = [];
      try {
        redResponses = UrlFetchApp.fetchAll(redirectRequests);
      } catch (e) {
        redResponses = redirectRequests.map(req => {
          if (overallStartTime && maxTimeMs && (new Date().getTime() - overallStartTime > maxTimeMs)) return null;
          try {
            return UrlFetchApp.fetch(req.url, req);
          } catch (innerErr) {
            return null;
          }
        });
      }

      redResponses.forEach((res, k) => {
        const origIdx = redirectTargetIndices[k];
        if (isStrictCorporateJapaneseSite(res)) {
          results[origIdx] = true;
        }
      });
    }
  }
  return results;
}

/**
 * HTML解析（海外サイト・ブログ・エラーページを厳格除外）
 */
function isStrictCorporateJapaneseSite(response) {
  if (!response) return false;

  try {
    const code = response.getResponseCode();
    if (code < 200 || code >= 300) return false;

    const html = response.getContentText();
    if (!html || html.length < 300) return false;

    const htmlLangMatch = html.match(/<html[^>]*\blang=["']?([a-zA-Z-]+)["']?/i);
    if (htmlLangMatch) {
      const lang = htmlLangMatch[1].toLowerCase();
      if (!lang.startsWith("ja")) {
        return false;
      }
    }

    const visibleText = html
      .replace(/<!--[\s\S]*?-->/g, "")
      .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, "")
      .replace(/<style\b[^<]*(?:(?!<\/style>)<[^<]*)*<\/style>/gi, "")
      .replace(/<noscript\b[^<]*(?:(?!<\/noscript>)<[^<]*)*<\/noscript>/gi, "")
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " ")
      .trim();

    if (visibleText.length < 120) return false;

    // レンタルサーバー初期ページ・工事中・ドメインパーキング除外
    if (/(このドメインは|初期ページ|準備中です|Coming Soon|Under Construction|Index of \/|Apache2|Welcome to nginx|さくらのレンタルサーバ|エックスサーバー|ロリポップ|お名前\.com)/i.test(visibleText) && visibleText.length < 400) {
      return false;
    }

    const kanaMatches = visibleText.match(/[\u3040-\u309F\u30A0-\u30FF]/g);
    const kanaCount = kanaMatches ? kanaMatches.length : 0;
    if (kanaCount < 80) return false;

    const jaAllMatches = visibleText.match(/[\u3040-\u309F\u30A0-\u30FF\u4E00-\u9FAF]/g);
    const jaAllCount = jaAllMatches ? jaAllMatches.length : 0;
    if ((jaAllCount / visibleText.length) < 0.20) return false;

    const corporateWords = /(会社概要|事業内容|店舗情報|アクセス|営業時間|企業情報|サービス紹介|代表挨拶|特定商取引法|法人番号|資本金|代表取締役)/;
    const hasCorporateSignal = corporateWords.test(visibleText);

    let blogScore = 0;
    if (/(この記事を書いた人|プロフィール|最近の投稿|最新の記事|アーカイブ|月別アーカイブ|タグクラウド|コメントを残す|関連記事|シェアする|目次|次の記事|前の記事|カテゴリー一覧)/.test(visibleText)) {
      blogScore += 2;
    }
    if (/og:type["']\s*content=["']article["']/i.test(html)) {
      blogScore += 2;
    }
    if (/(wp-block-post|entry-content|post-meta|blog-post|hentry|author-info)/i.test(html)) {
      blogScore += 1;
    }
    const articleTagCount = (html.match(/<article\b/gi) || []).length;
    if (articleTagCount >= 3 && !hasCorporateSignal) {
      blogScore += 2;
    }

    if (!hasCorporateSignal && blogScore >= 2) {
      return false;
    }

    return true;
  } catch (e) {
    return false;
  }
}

function normalizeDomainKey(domainStr) {
  if (!domainStr) return "";
  let clean = domainStr.toString().trim().toLowerCase();
  clean = clean.replace(/^https?:\/\//, '');
  clean = clean.split('/')[0];
  clean = clean.split(':')[0];
  clean = clean.replace(/^www\./, '');
  return clean;
}

function getExistingDomainsNormalized(sheet, realLastRow) {
  const existing = new Set();
  if (realLastRow > 1) {
    const values = sheet.getRange(2, 1, realLastRow - 1, 1).getValues();
    values.forEach(row => {
      const key = normalizeDomainKey(row[0]);
      if (key) existing.add(key);
    });
  }
  return existing;
}

function resolveDomainIpsParallel(domains, overallStartTime, maxTimeMs) {
  const ipMap = {};
  const BATCH_SIZE = 25;

  for (let i = 0; i < domains.length; i += BATCH_SIZE) {
    if (overallStartTime && maxTimeMs && (new Date().getTime() - overallStartTime > maxTimeMs)) {
      break;
    }

    const chunk = domains.slice(i, i + BATCH_SIZE);
    const requests = chunk.map(d => ({
      url: `https://dns.google/resolve?name=${encodeURIComponent(d)}&type=A`,
      method: "get",
      muteHttpExceptions: true
    }));

    try {
      const responses = UrlFetchApp.fetchAll(requests);
      responses.forEach((res, idx) => {
        const domain = chunk[idx];
        if (res && res.getResponseCode() === 200) {
          try {
            const json = JSON.parse(res.getContentText());
            const answers = json.Answer || [];
            for (const ans of answers) {
              if (ans.type === 1) {
                ipMap[domain] = ans.data;
                break;
              }
            }
          } catch (e) {}
        }
      });
    } catch (e) {}
  }
  return ipMap;
}

function getIpPrefix(ip) {
  if (!ip) return null;
  const parts = ip.trim().split('.');
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.${parts[2]}`;
  }
  return null;
}

function appendRowsToSheet(sheet, newRows, currentRealLastRow) {
  if (currentRealLastRow === 0) {
    sheet.appendRow(["ドメイン名", "IPアドレス (識別名)", "日付", "閲覧済", "当たり"]);
    sheet.getRange(1, 1, 1, 5).setFontWeight("bold");
  }

  const startRow = (currentRealLastRow === 0 ? 1 : currentRealLastRow) + 1;
  sheet.getRange(startRow, 1, newRows.length, newRows[0].length).setValues(newRows);
  sheet.getRange(startRow, 4, newRows.length, 2).insertCheckboxes();
}

function fetchRecentDomainsDeepSearchByPrefix(prefix, daysLimit, overallStartTime, maxTimeMs) {
  const domainList = [];
  const queryStr = `ip:"${prefix}.0/24"`;
  const now = new Date().getTime();
  const limitTime = now - (daysLimit * 24 * 60 * 60 * 1000);

  let searchAfter = null;
  let pageCount = 0;
  const maxPages = 3;

  while (pageCount < maxPages) {
    if (new Date().getTime() - overallStartTime > maxTimeMs) break;

    let targetUrl = `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(queryStr)}&size=100`;
    if (searchAfter) targetUrl += `&search_after=${encodeURIComponent(searchAfter)}`;

    const options = {
      "method": "get",
      "headers": { 
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36"
      },
      "muteHttpExceptions": true
    };

    try {
      const response = UrlFetchApp.fetch(targetUrl, options);
      if (response.getResponseCode() !== 200) break;

      const json = JSON.parse(response.getContentText());
      const results = json.results || [];
      if (results.length === 0) break;

      results.forEach(res => {
        const page = res.page || {};
        const task = res.task || {};
        const domainName = page.domain || task.domain;
        const timeStr = task.time || res.indexedAt;

        if (domainName && /^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(domainName)) {
          if (timeStr) {
            const d = new Date(timeStr);
            const timeEpoch = d.getTime();
            if (!isNaN(timeEpoch) && timeEpoch >= limitTime) {
              domainList.push({ 
                domain: domainName.trim(), 
                date: formatISOStyle(d) 
              });
            }
          }
        }
      });

      if (json.has_more && results.length > 0) {
        const lastResult = results[results.length - 1];
        if (lastResult.sort && Array.isArray(lastResult.sort)) {
          searchAfter = lastResult.sort.join(',');
        } else break;
      } else break;

      pageCount++;
      Utilities.sleep(500);
    } catch (e) {
      break;
    }
  }

  return domainList;
}

function updateFilterRange(sheet, finalLastRow) {
  if (finalLastRow > 0) {
    sheet.autoResizeColumns(1, 5);
    const currentFilter = sheet.getFilter();
    const criteriaMap = {};

    if (currentFilter) {
      for (let col = 1; col <= 5; col++) {
        const criteria = currentFilter.getColumnFilterCriteria(col);
        if (criteria) criteriaMap[col] = criteria;
      }
      currentFilter.remove();
    }

    const newFilter = sheet.getRange(1, 1, finalLastRow, 5).createFilter();
    Object.keys(criteriaMap).forEach(colStr => {
      const col = parseInt(colStr, 10);
      newFilter.setColumnFilterCriteria(col, criteriaMap[col]);
    });
  }
}

function getTargetIpList(spreadsheet) {
  let configSheet = spreadsheet.getSheetByName("設定");
  if (!configSheet) return [];
  const lastRow = configSheet.getLastRow();
  if (lastRow < 2) return [];

  const rows = configSheet.getRange(2, 1, lastRow - 1, 2).getValues();
  const ipList = [];

  rows.forEach(row => {
    const label = row[0] ? row[0].toString().trim() : "";
    const ip = row[1] ? row[1].toString().trim() : "";

    if (ip && /^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
      ipList.push({ ip: ip, name: label || ip });
    }
  });

  return ipList;
}

function formatISOStyle(date) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}
