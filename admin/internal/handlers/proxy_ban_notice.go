package handlers

import (
	"fmt"
	"html/template"
	"time"
)

// proxyBanNoticeFor: how long after an automatic ban was last withheld from
// a proxy's own address the bar stays up.
const proxyBanNoticeFor = 24 * time.Hour

// ProxyBanNotice: the bar under the header that says an automatic ban was
// due on a proxy's or a load balancer's own address and was not placed
// (partial_proxy_ban_notice.html, part of header_tools like the ban list
// notice).  nginx takes that address for the visitor's, so everyone behind it
// counts as one -- against the rate limits as well -- and nothing else on the
// site shows it.  nil when none was withheld in the last proxyBanNoticeFor.
type ProxyBanNotice struct {
	IP     string
	AtHTML template.HTML // a <time> the page's script shows in the operator's time zone
}

func (h *Handler) proxyBanNotice() *ProxyBanNotice {
	if h == nil {
		return nil
	}
	ip, at := h.BanMgr.ProxySideRefusal()
	if ip == "" || time.Since(at) > proxyBanNoticeFor {
		return nil
	}
	t := at.UTC()
	return &ProxyBanNotice{IP: ip, AtHTML: template.HTML(fmt.Sprintf(`<time class="js-datetime" data-ts="%d">%s</time>`,
		t.Unix(), t.Format(time.DateTime+" UTC")))}
}
