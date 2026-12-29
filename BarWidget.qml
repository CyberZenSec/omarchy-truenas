import QtQuick
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

BarWidget {
  id: root
  moduleName: "cyberzensec.truenas"

  // Live state, also settable via `omarchy agent look plugin --set`.
  property bool configured: false
  property bool reachable: false
  property bool loading: false
  property bool popupOpen: false
  property string host: ""
  property string openUrl: ""
  property string version: ""
  property string uptime: ""
  property int cores: -1
  property real physmem: -1
  property real load1: -1
  property real load5: -1
  property real load15: -1
  property var pools: []
  property var alerts: []
  property int alertCritical: 0
  property int alertWarning: 0
  property int appsTotal: -1
  property int appsRunning: -1
  property int appsUpgrades: -1
  property int servicesRunning: -1
  property int servicesTotal: -1
  property int disksTotal: -1
  property string errorText: ""

  // Previous sample for change alerts.
  property bool lastPoolDown: false
  property int lastAlertCritical: 0
  property bool sawStatus: false

  // Optional periodic refresh, off by default (minutes, 0 = disabled).
  readonly property int refreshMinutes: {
    var v = Number(root.setting("refreshMinutes", 0))
    return isFinite(v) && v >= 0 && v <= 1440 ? Math.floor(v) : 0
  }

  // Optional notifications when a pool degrades or a critical alert appears.
  readonly property bool notifyChanges: root.setting("notifyChanges", false) === true

  readonly property bool compactBar: root.vertical || root.barSize < Style.bar.sizeHorizontal

  readonly property string scriptPath: {
    var url = String(Qt.resolvedUrl("scripts/truenas.py"))
    return url.indexOf("file://") === 0 ? url.slice(7) : url
  }

  function anyPoolDown(list) {
    for (var i = 0; i < list.length; i++) {
      if (list[i] && list[i].healthy === false) return true
    }
    return false
  }

  readonly property bool poolDown: anyPoolDown(pools)
  readonly property bool attention: poolDown || alertCritical > 0

  readonly property string barLabel: {
    if (!configured) return "\u{F10C}"
    if (!reachable) return "\u{F05E}"
    if (attention) return "\u{F071}"
    return "\u{F233}"
  }

  readonly property string tipText: {
    if (!configured) return strings.t("tooltip.unconfigured")
    if (loading) return strings.t("tooltip.loading")
    if (!reachable) return strings.t("tooltip.offline")
    if (attention) return strings.t("tooltip.down")
    return strings.t("tooltip.up")
  }

  function close() {
    popupOpen = false
  }

  // Only plain characters reach the shell command line for notifications.
  function safeNotify(raw, maxLen) {
    var s = String(raw || "").replace(/[^A-Za-z0-9 .:_\/+\-()]/g, " ").replace(/\s+/g, " ").trim()
    return s.slice(0, maxLen)
  }

  function notify(title, body) {
    var t = safeNotify(title, 60)
    var b = safeNotify(body, 140)
    if (t === "" || b === "" || !root.bar) return
    root.bar.run("omarchy-notification-send '" + t + "' '" + b + "'")
  }

  function clean(raw, maxLen) {
    var s = String(raw === null || raw === undefined ? "" : raw)
    s = s.replace(/[\u0000-\u001f<>]+/g, " ").replace(/\s+/g, " ").trim()
    if (s.length > maxLen) s = s.slice(0, maxLen)
    return s
  }

  function clampNumber(val, lo, hi, fallback) {
    var n = Number(val)
    if (!isFinite(n) || n < lo || n > hi) return fallback
    return n
  }

  function formatBytes(bytes) {
    if (bytes < 0) return "—"
    var gb = bytes / 1073741824
    return strings.t("gb").arg(Commons.I18n.formatNumber(gb, gb >= 100 ? 0 : 1))
  }

  function formatLoad() {
    if (root.load1 < 0) return "—"
    var parts = [Commons.I18n.formatNumber(root.load1, 2)]
    if (root.load5 >= 0) parts.push(Commons.I18n.formatNumber(root.load5, 2))
    if (root.load15 >= 0) parts.push(Commons.I18n.formatNumber(root.load15, 2))
    return parts.join(" ")
  }

  function applyStatus(raw) {
    if (!raw || raw.length > 200000) return
    var obj
    try {
      obj = JSON.parse(String(raw).trim())
    } catch (e) {
      return
    }
    if (!obj || typeof obj !== "object") return
    root.loading = false

    if (obj.error === "not_configured") {
      root.configured = false
      root.reachable = false
      root.errorText = ""
      return
    }
    root.configured = true

    if (obj.ok !== true) {
      root.reachable = false
      root.errorText = clean(obj.error || "unreachable", 80)
      return
    }

    root.reachable = true
    root.errorText = ""
    root.host = clean(obj.host || "", 48)
    root.openUrl = String(obj.url || "")
    root.version = clean(obj.version || "", 40)
    root.uptime = clean(obj.uptime || "", 48)
    root.cores = clampNumber(obj.cores, -1, 100000, -1)
    root.physmem = clampNumber(obj.physmem, -1, 1e15, -1)
    root.load1 = clampNumber(obj.load1, -1, 100000, -1)
    root.load5 = clampNumber(obj.load5, -1, 100000, -1)
    root.load15 = clampNumber(obj.load15, -1, 100000, -1)
    root.alertCritical = clampNumber(obj.alerts_critical, 0, 100000, 0)
    root.alertWarning = clampNumber(obj.alerts_warning, 0, 100000, 0)
    root.appsTotal = clampNumber(obj.apps_total, -1, 100000, -1)
    root.appsRunning = clampNumber(obj.apps_running, -1, 100000, -1)
    root.appsUpgrades = clampNumber(obj.apps_upgrades, -1, 100000, -1)
    root.servicesTotal = clampNumber(obj.services_total, -1, 100000, -1)
    root.servicesRunning = clampNumber(obj.services_running, -1, 100000, -1)
    root.disksTotal = clampNumber(obj.disks_total, -1, 100000, -1)

    var plist = []
    if (Array.isArray(obj.pools)) {
      for (var i = 0; i < obj.pools.length && i < 16; i++) {
        var p = obj.pools[i]
        if (!p || typeof p !== "object") continue
        plist.push({
          name: clean(p.name, 40),
          status: clean(p.status, 16).toLowerCase(),
          healthy: p.healthy === true,
          size: clampNumber(p.size, -1, 1e18, -1),
          allocated: clampNumber(p.allocated, -1, 1e18, -1),
          pct: clampNumber(p.pct, -1, 100, -1)
        })
      }
    }
    root.pools = plist

    var alist = []
    if (Array.isArray(obj.alerts)) {
      for (var j = 0; j < obj.alerts.length && j < 8; j++) {
        var a = obj.alerts[j]
        if (!a || typeof a !== "object") continue
        alist.push({
          level: clean(a.level, 16).toLowerCase(),
          text: clean(a.text, 120),
          time: clean(a.time, 32)
        })
      }
    }
    root.alerts = alist

    var down = anyPoolDown(plist)
    if (root.notifyChanges && root.sawStatus) {
      if (down && !root.lastPoolDown) {
        var badName = root.host
        for (var k = 0; k < plist.length; k++) {
          if (plist[k].healthy === false) {
            badName = plist[k].name
            break
          }
        }
        notify(strings.t("notify.poolDownTitle"), strings.t("notify.poolDownBody").arg(badName).arg(root.host))
      }
      if (root.alertCritical > root.lastAlertCritical) {
        notify(strings.t("notify.criticalTitle"), strings.t("notify.criticalBody").arg(root.alertCritical).arg(root.host))
      }
    }
    root.lastPoolDown = down
    root.lastAlertCritical = root.alertCritical
    root.sawStatus = true
  }

  function refresh() {
    if (statusProc.running) return
    root.loading = true
    statusProc.running = true
  }

  function openNas() {
    if (root.openUrl.indexOf("https://") === 0) Qt.openUrlExternally(root.openUrl)
  }

  function fmtPct(val) {
    if (val < 0) return "—"
    return strings.t("percent").arg(Commons.I18n.formatNumber(val, 0))
  }

  onPopupOpenChanged: {
    if (popupOpen) refresh()
  }

  Component.onCompleted: refresh()

  // Optional periodic refresh while the widget sits idle (off by default).
  Timer {
    interval: root.refreshMinutes * 60000
    repeat: true
    running: root.refreshMinutes > 0 && root.visible
    onTriggered: root.refresh()
  }

  // While the popup is open, keep status live. Stops when the popup closes,
  // so the idle bar spawns nothing.
  Timer {
    interval: 3000
    repeat: true
    running: root.popupOpen
    onTriggered: root.refresh()
  }

  Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  Process {
    id: statusProc
    running: false
    command: ["python3", root.scriptPath, "status"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.applyStatus(text)
    }
    onExited: function(exitCode) {
      if (root.loading) root.loading = false
    }
  }

  // Kill a stuck helper so a slow NAS cannot block later refreshes.
  Timer {
    interval: 15000
    repeat: false
    running: statusProc.running
    onTriggered: {
      if (statusProc.running) statusProc.running = false
      root.loading = false
      root.errorText = strings.t("timeout")
    }
  }

  visible: true
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.barLabel
    tooltipText: root.popupOpen ? "" : root.tipText
    dimmed: !root.configured || !root.reachable
    active: root.configured && root.reachable && root.attention
    activeColor: root.bar ? root.bar.urgent : Commons.Color.urgent
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton) root.refresh()
      else root.popupOpen = !root.popupOpen
    }
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(root.compactBar ? 280 : 300))
    contentHeight: popup.fittedContentHeight(column.implicitHeight)

    Column {
      id: column
      width: parent.width
      spacing: Style.spacing.lg

      // Header
      Item {
        width: parent.width
        height: Math.max(headerLeft.implicitHeight, headerHost.implicitHeight)

        Row {
          id: headerLeft
          anchors.left: parent.left
          anchors.verticalCenter: parent.verticalCenter
          spacing: Style.spacing.md

          Text {
            textFormat: Text.PlainText
            anchors.verticalCenter: parent.verticalCenter
            text: root.barLabel
            color: !root.configured ? Util.alpha(Commons.Color.popups.text, 0.5)
              : (!root.reachable ? Commons.Color.urgent
              : (root.attention ? Commons.Color.warning : Commons.Color.accent))
            font.family: Style.font.family
            font.pixelSize: Style.font.icon
          }

          Text {
            textFormat: Text.PlainText
            anchors.verticalCenter: parent.verticalCenter
            text: strings.t("title")
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.subtitle
            font.bold: true
          }
        }

        Text {
          id: headerHost
          textFormat: Text.PlainText
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          text: root.host
          color: Util.alpha(Commons.Color.popups.text, 0.6)
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }
      }

      // Not configured
      Column {
        width: parent.width
        spacing: Style.spacing.xs
        visible: !root.configured

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.Wrap
          text: strings.t("setupHint")
          color: Util.alpha(Commons.Color.popups.text, 0.8)
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }
      }

      // Offline / error
      Column {
        width: parent.width
        spacing: Style.spacing.xs
        visible: root.configured && !root.reachable

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.Wrap
          text: strings.t("offline")
          color: Commons.Color.urgent
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.Wrap
          visible: root.errorText !== ""
          text: strings.t("errorWith").arg(root.errorText)
          color: Util.alpha(Commons.Color.popups.text, 0.6)
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }
      }

      // Metrics
      Column {
        width: parent.width
        spacing: Style.spacing.xs
        visible: root.configured && root.reachable

        Repeater {
          model: [
            { label: strings.t("version"), value: root.version, show: root.version !== "" },
            { label: strings.t("uptime"), value: root.uptime !== "" ? root.uptime : "—", show: root.uptime !== "" },
            { label: strings.t("load"), value: root.formatLoad(), show: root.load1 >= 0 },
            { label: strings.t("cores"), value: root.cores >= 0 ? String(root.cores) : "—", show: root.cores >= 0 },
            { label: strings.t("memory"), value: root.formatBytes(root.physmem), show: root.physmem >= 0 },
            { label: strings.t("apps"), value: root.appsTotal >= 0 ? strings.t("appsValue").arg(root.appsRunning).arg(root.appsTotal) : "—", show: root.appsTotal >= 0 },
            { label: strings.t("appUpdates"), value: String(root.appsUpgrades), show: root.appsUpgrades > 0, warn: root.appsUpgrades > 0 },
            { label: strings.t("services"), value: root.servicesTotal >= 0 ? strings.t("servicesValue").arg(root.servicesRunning).arg(root.servicesTotal) : "—", show: root.servicesTotal >= 0 },
            { label: strings.t("disks"), value: String(root.disksTotal), show: root.disksTotal >= 0 }
          ]
          delegate: Item {
            required property var modelData
            visible: modelData.show
            width: parent.width
            height: visible ? Math.max(rowLabel.implicitHeight, rowValue.implicitHeight) : 0

            Text {
              id: rowLabel
              textFormat: Text.PlainText
              anchors.left: parent.left
              anchors.verticalCenter: parent.verticalCenter
              text: modelData.label
              color: Util.alpha(Commons.Color.popups.text, 0.65)
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
            }

            Text {
              id: rowValue
              textFormat: Text.PlainText
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              text: modelData.value
              color: modelData.warn ? Commons.Color.warning : Commons.Color.popups.text
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
              font.bold: true
            }
          }
        }
      }

      // Storage pools
      Column {
        width: parent.width
        spacing: Style.spacing.xs
        visible: root.configured && root.reachable && root.pools.length > 0

        Rectangle {
          width: parent.width
          height: Style.spacing.hairline
          color: Util.alpha(Commons.Color.popups.text, 0.12)
        }

        Text {
          textFormat: Text.PlainText
          text: strings.t("pools")
          color: Util.alpha(Commons.Color.popups.text, 0.65)
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          font.bold: true
        }

        Repeater {
          model: root.pools
          delegate: Item {
            required property var modelData
            width: parent.width
            height: Math.max(poolName.implicitHeight, poolStatus.implicitHeight)

            Text {
              id: poolName
              textFormat: Text.PlainText
              anchors.left: parent.left
              anchors.right: poolStatus.left
              anchors.rightMargin: Style.spacing.md
              anchors.verticalCenter: parent.verticalCenter
              elide: Text.ElideRight
              text: modelData.name
              color: Util.alpha(Commons.Color.popups.text, 0.85)
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
            }

            Text {
              id: poolStatus
              textFormat: Text.PlainText
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              text: {
                var parts = [modelData.status !== "" ? modelData.status : strings.t("poolDegraded")]
                if (modelData.pct >= 0) parts.push(strings.t("poolUsed").arg(Commons.I18n.formatNumber(modelData.pct, 0)))
                return parts.join(" · ")
              }
              color: modelData.healthy ? Commons.Color.accent : Commons.Color.urgent
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
              font.bold: !modelData.healthy
            }
          }
        }
      }

      // Alerts
      Column {
        width: parent.width
        spacing: Style.spacing.xs
        visible: root.configured && root.reachable

        Rectangle {
          width: parent.width
          height: Style.spacing.hairline
          color: Util.alpha(Commons.Color.popups.text, 0.12)
        }

        Item {
          width: parent.width
          height: Math.max(alertTitle.implicitHeight, alertCounts.implicitHeight)

          Text {
            id: alertTitle
            textFormat: Text.PlainText
            anchors.left: parent.left
            anchors.verticalCenter: parent.verticalCenter
            text: strings.t("alerts")
            color: Util.alpha(Commons.Color.popups.text, 0.65)
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
            font.bold: true
          }

          Text {
            id: alertCounts
            textFormat: Text.PlainText
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            visible: root.alertCritical + root.alertWarning > 0
            text: strings.t("alertCounts").arg(root.alertCritical).arg(root.alertWarning)
            color: Util.alpha(Commons.Color.popups.text, 0.55)
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
        }

        Text {
          textFormat: Text.PlainText
          visible: root.alerts.length === 0
          text: strings.t("noAlerts")
          color: Util.alpha(Commons.Color.popups.text, 0.5)
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Repeater {
          model: root.alerts
          delegate: Text {
            required property var modelData
            textFormat: Text.PlainText
            width: parent.width
            wrapMode: Text.Wrap
            text: {
              var lvl = modelData.level !== "" ? modelData.level.toUpperCase() : "?"
              return lvl + " · " + modelData.text
            }
            color: modelData.level === "critical" || modelData.level === "error" || modelData.level === "alert" || modelData.level === "emergency"
              ? Commons.Color.urgent
              : (modelData.level === "warning" ? Commons.Color.warning : Util.alpha(Commons.Color.popups.text, 0.75))
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
        }
      }

      // Actions
      Row {
        width: parent.width
        spacing: Style.spacing.sm
        visible: root.configured && root.reachable

        Button {
          text: strings.t("refresh")
          bordered: true
          focusable: true
          fontSize: Style.font.bodySmall
          onClicked: root.refresh()
        }

        Button {
          text: strings.t("open")
          bordered: true
          focusable: true
          fontSize: Style.font.bodySmall
          onClicked: root.openNas()
        }
      }
    }
  }
}
