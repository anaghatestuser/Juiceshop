describe('/metrics/', () => {
  describe('challenge "exposedMetrics"', () => {
    it('Accessing the /metrics route without authentication is refused', () => {
      cy.request({ url: '/metrics', failOnStatusCode: false })
        .its('status')
        .should('eq', 403)
    })
  })
})
