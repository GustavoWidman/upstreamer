use super::{Compiler, Ctx, REDIRECT_SITE, TOKENS_SITE, Where};
use crate::plan::{Action, Block, Observe, RouteLabel, RouteSlot, SitePlan};

impl Compiler<'_> {
    pub(super) fn route_slot(&mut self) -> RouteSlot {
        let site = self.site.name.clone();
        let route = self.site.named.last().map_or("", |n| &**n).to_owned();
        self.intern_route(&site, &route)
    }

    pub(super) fn slot(&mut self, ctx: Ctx) -> Option<RouteSlot> {
        (!ctx.in_error_route).then(|| self.route_slot())
    }

    pub(super) fn redirect_slots(&mut self) -> [Option<RouteSlot>; 2] {
        [
            Some(self.intern_route(REDIRECT_SITE, "redirect_http")),
            Some(self.intern_route(REDIRECT_SITE, "acme_challenge")),
        ]
    }

    pub(super) fn tokens_slots(&mut self) -> [Option<RouteSlot>; 2] {
        [
            Some(self.intern_route(TOKENS_SITE, "acme_challenge")),
            Some(self.intern_route(TOKENS_SITE, "not_found")),
        ]
    }

    fn intern_route(&mut self, site: &str, route: &str) -> RouteSlot {
        let index = match self
            .routes
            .iter()
            .position(|l| &*l.site == site && &*l.route == route)
        {
            Some(index) => index,
            None => {
                self.routes.push(RouteLabel {
                    site: site.into(),
                    route: route.into(),
                });
                self.routes.len() - 1
            }
        };
        RouteSlot(index as u16)
    }

    pub(super) fn metrics(&mut self, at: &Where) {
        self.metrics = true;
        for limit in std::mem::take(&mut self.site.unguarded_limits) {
            self.warn(
                &limit,
                format!(
                    "this limit has one bucket for every request, so it also limits the scrapes of {}; add a `when`",
                    super::describe(at)
                ),
            );
        }
        if let (0, Some(addr)) = (self.site.guarded, self.site.exposed) {
            self.warn(
                at,
                format!(
                    "metrics are served to anyone who reaches {addr}; add a `when` or listen on loopback"
                ),
            );
        }
    }

    pub(super) fn observe(&self, sites: &mut [SitePlan]) {
        for site in sites {
            if self.metrics {
                site.observe = Some(Observe {
                    log: site.observe.and_then(|o| o.log),
                    metrics: true,
                });
            } else {
                drop_slots(&mut site.routes);
            }
        }
    }
}

fn drop_slots(block: &mut Block) {
    for step in block.steps.iter_mut() {
        match &mut step.action {
            Action::Answer(_, slot) => *slot = None,
            Action::Block(nested) => drop_slots(nested),
            _ => {}
        }
    }
}
