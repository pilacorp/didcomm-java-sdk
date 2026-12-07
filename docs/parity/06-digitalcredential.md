# Parity: digitalcredential (com.pila.credential.digitalcredential)

Reference: go-credential-sdk v1.14.1. Tests: src/test/java/com/pila/credential/digitalcredential.
Interop: VerifyTest.endToEndAndGo checks a credential, presentation and status token produced by Go.

| Case | Status | Java class / test | Note |
|---|---|---|---|
| DC-A01 | PORTED | SdJwtVc.parse/serialize |  |
| DC-A02 | PORTED | SdJwtVc.hash |  |
| DC-A03 | PORTED | SdJwtVc.issue, IssueRequest.validate |  |
| DC-A04 | PORTED | SdJwtVc.present |  |
| DC-A05 | PORTED | SdJwtVc.verify, VerificationResult |  |
| DC-A06 | PORTED | DcException.Code, PolicyException, JoseException.Code.KEY_BINDING_UNSUPPORTED |  |
| DC-A07 | PORTED | VerifyOptions |  |
| DC-A08 | PORTED | VerifyOptions |  |
| DC-A09 | PORTED | VerifyOptions |  |
| DC-A10 | PORTED | VerifyOptions |  |
| DC-A12 | PORTED | VerifyOptions, statuslist.StatusChecker |  |
| DC-A13 | PORTED | VerifyOptions |  |
| DC-A14 | PORTED | VerifyOptions |  |
| DC-A15 | PORTED | issuerkey.SigningKey, IssuerKey |  |
| DC-A16 | PORTED | issuerkey.IssuerKeyResolver (didresolver.DidResolver implements it) |  |
| DC-A17 | PORTED | IssuerKeyResolver.select |  |
| DC-A18 | PORTED | IssuerKeyResolver.multi |  |
| DC-A19 | PORTED | issuermeta.IssuerMetadataResolver |  |
| DC-A20 | PORTED | RedirectPolicy |  |
| DC-A21 | PORTED | IssuerMetadataResolver.metadataUrl |  |
| DC-A22 | PORTED | common.util.BoundedHttp.Failure/Kind, StatusException |  |
| DC-A26 | PORTED | statuslist.StatusList |  |
| DC-A27 | PORTED | StatusList.encode/decode |  |
| DC-A28 | PORTED | StatusList.issueToken, TokenClaims |  |
| DC-A29 | PORTED | statuslist.StatusRef |  |
| DC-A30 | PORTED | statuslist.StatusListChecker |  |
| DC-A31 | PORTED | StatusListException.Kind, BoundedHttp |  |
| DC-A32 | PORTED | typemeta.Document, Encoded |  |
| DC-A33 | PORTED | TypeMetadata.integrity/checkIntegrity |  |
| DC-A34 | PORTED | TypeResolver.statics/multi, TypeRef |  |
| DC-A35 | PORTED | typemeta.HttpTypeResolver |  |
| DC-A36 | PORTED | TypeMetadata.load |  |
| DC-A37 | PORTED | TypeMetadata.validateClaims/validateIssuance |  |
| DC-A38 | PORTED | TypeMetadataException.Kind |  |
| DC-A39 | PORTED | digitalcredential.internal (SafeFetch, Origins, Uris, Sri, JsonInt, BudgetCache) |  |
| DC-001 | PORTED | IssuePresentTest.parseSerializeHash |  |
| DC-002 | PORTED | IssuePresentTest.parseSerializeHash |  |
| DC-003 | PORTED | IssuePresentTest.parseSerializeHash |  |
| DC-004 | PORTED | IssuePresentTest.parseSerializeHash |  |
| DC-005 | N/A | IssuePresentTest.parseSerializeHash | Java has no zero-value credential: the constructor is private |
| DC-006 | PORTED | IssuePresentTest |  |
| DC-007 | PORTED | IssuePresentTest |  |
| DC-008 | PORTED | IssuePresentTest |  |
| DC-009 | PORTED | IssuePresentTest |  |
| DC-010 | PORTED | IssuePresentTest |  |
| DC-011 | PORTED | IssuePresentTest |  |
| DC-012 | PORTED | IssuePresentTest |  |
| DC-013 | PORTED | IssuePresentTest |  |
| DC-014 | PORTED | IssuePresentTest |  |
| DC-015 | PORTED | IssuePresentTest |  |
| DC-016 | PORTED | IssuePresentTest |  |
| DC-017 | PORTED | IssuePresentTest |  |
| DC-018 | PORTED | IssuePresentTest |  |
| DC-019 | PORTED | IssuePresentTest |  |
| DC-020 | PORTED | IssuePresentTest |  |
| DC-021 | PORTED | IssuePresentTest |  |
| DC-022 | PORTED | IssuePresentTest |  |
| DC-023 | PORTED | IssuePresentTest |  |
| DC-024 | PORTED | IssuePresentTest |  |
| DC-025 | PORTED | IssuePresentTest |  |
| DC-026 | PORTED | IssuePresentTest |  |
| DC-027 | PORTED | IssuePresentTest |  |
| DC-028 | PORTED | IssuePresentTest |  |
| DC-029 | PORTED | IssuePresentTest |  |
| DC-030 | PORTED | IssuePresentTest |  |
| DC-031 | PORTED | IssuePresentTest |  |
| DC-032 | PORTED | IssuePresentTest |  |
| DC-033 | PORTED | IssuePresentTest |  |
| DC-034 | PORTED | IssuePresentTest |  |
| DC-035 | PORTED | IssuePresentTest |  |
| DC-036 | PORTED | IssuePresentTest |  |
| DC-037 | PORTED | IssuePresentTest |  |
| DC-038 | PORTED | IssuePresentTest.present* |  |
| DC-039 | PORTED | IssuePresentTest.present* |  |
| DC-040 | PORTED | IssuePresentTest.present* |  |
| DC-041 | PORTED | IssuePresentTest.present* |  |
| DC-042 | PORTED | IssuePresentTest.present* |  |
| DC-043 | PORTED | IssuePresentTest.present* |  |
| DC-044 | PORTED | IssuePresentTest.present* |  |
| DC-045 | PORTED | IssuePresentTest.present* |  |
| DC-046 | PORTED | IssuePresentTest.present* |  |
| DC-047 | PORTED | IssuePresentTest.present* |  |
| DC-048 | PORTED | IssuePresentTest.present* |  |
| DC-049 | PORTED | IssuePresentTest.present* |  |
| DC-050 | PORTED | IssuePresentTest.present* |  |
| DC-051 | PORTED | IssuePresentTest.present* |  |
| DC-052 | PORTED | IssuePresentTest.present* |  |
| DC-053 | PORTED | IssuePresentTest.present* |  |
| DC-054 | PORTED | IssuePresentTest.present* |  |
| DC-055 | PORTED | IssuePresentTest.present* |  |
| DC-056 | PORTED | IssuePresentTest.present* |  |
| DC-057 | PORTED | IssuePresentTest.present* |  |
| DC-058 | PORTED | IssuePresentTest.present* |  |
| DC-059 | PORTED | IssuePresentTest.present* |  |
| DC-060 | PORTED | VerifyTest |  |
| DC-061 | PORTED | VerifyTest |  |
| DC-062 | PORTED | VerifyTest |  |
| DC-063 | PORTED | VerifyTest |  |
| DC-064 | PORTED | VerifyTest |  |
| DC-065 | PORTED | VerifyTest |  |
| DC-066 | PORTED | VerifyTest |  |
| DC-067 | PORTED | VerifyTest |  |
| DC-068 | PORTED | VerifyTest |  |
| DC-069 | PORTED | VerifyTest |  |
| DC-070 | PORTED | VerifyTest |  |
| DC-071 | PORTED | VerifyTest |  |
| DC-072 | PORTED | VerifyTest |  |
| DC-073 | PORTED | VerifyTest |  |
| DC-074 | PORTED | VerifyTest |  |
| DC-075 | PORTED | VerifyTest |  |
| DC-076 | PORTED | VerifyTest |  |
| DC-077 | PORTED | VerifyTest |  |
| DC-078 | PORTED | VerifyTest |  |
| DC-079 | PORTED | VerifyTest |  |
| DC-080 | PORTED | VerifyTest |  |
| DC-081 | PORTED | VerifyTest |  |
| DC-082 | PORTED | VerifyTest | P-384 tested; an off-curve key takes the same branch |
| DC-083 | PORTED | VerifyTest |  |
| DC-084 | PORTED | VerifyTest |  |
| DC-085 | PORTED | VerifyTest |  |
| DC-086 | PORTED | VerifyTest |  |
| DC-087 | PORTED | VerifyTest |  |
| DC-088 | PORTED | VerifyTest |  |
| DC-089 | PORTED | VerifyTest |  |
| DC-090 | PORTED | VerifyTest |  |
| DC-091 | PORTED | VerifyTest |  |
| DC-092 | PORTED | VerifyTest |  |
| DC-093 | PORTED | VerifyTest |  |
| DC-094 | PORTED | VerifyTest |  |
| DC-095 | PORTED | VerifyTest |  |
| DC-099 | PORTED | VerifyTest |  |
| DC-100 | PORTED | VerifyTest |  |
| DC-101 | PORTED | VerifyTest |  |
| DC-102 | PORTED | VerifyTest |  |
| DC-103 | PORTED | VerifyTest |  |
| DC-104 | PORTED | VerifyTest |  |
| DC-105 | PORTED | VerifyTest |  |
| DC-106 | PORTED | VerifyTest |  |
| DC-107 | PORTED | VerifyTest |  |
| DC-108 | PORTED | VerifyTest |  |
| DC-109 | PORTED | VerifyTest |  |
| DC-110 | PORTED | VerifyTest |  |
| DC-111 | PORTED | VerifyTest |  |
| DC-112 | PORTED | VerifyTest |  |
| DC-113 | PORTED | VerifyTest |  |
| DC-114 | PORTED | VerifyTest |  |
| DC-115 | PORTED | VerifyTest |  |
| DC-116 | PORTED | VerifyTest |  |
| DC-117 | PORTED | VerifyTest |  |
| DC-118 | PORTED | VerifyTest |  |
| DC-119 | PORTED | VerifyTest |  |
| DC-120 | PORTED | VerifyTest |  |
| DC-121 | PORTED | VerifyTest |  |
| DC-122 | PORTED | VerifyTest |  |
| DC-123 | PORTED | VerifyTest |  |
| DC-124 | PORTED | VerifyTest |  |
| DC-125 | PORTED | VerifyTest |  |
| DC-126 | PORTED | VerifyTest |  |
| DC-127 | PORTED | VerifyTest |  |
| DC-128 | PORTED | VerifyTest |  |
| DC-129 | PORTED | VerifyTest |  |
| DC-130 | PORTED | VerifyTest |  |
| DC-131 | PORTED | VerifyTest |  |
| DC-132 | PORTED | VerifyTest |  |
| DC-133 | PORTED | VerifyTest |  |
| DC-134 | PORTED | VerifyTest |  |
| DC-135 | PORTED | VerifyTest |  |
| DC-140 | PORTED | VerifyTest | cancellation is thread interrupt: verify throws InterruptedException with the dependency error as cause |
| DC-141 | PORTED | VerifyTest.optionValidation |  |
| DC-142 | PORTED | VerifyTest.optionValidation |  |
| DC-143 | PORTED | VerifyTest.optionValidation | null checker/resolver/options; there are no option objects or contexts that could be null |
| DC-144 | PORTED | VerifyTest.optionValidation |  |
| DC-145 | PORTED | VerifyTest.optionValidation |  |
| DC-146 | PORTED | VerifyTest.optionValidation |  |
| DC-147 | PORTED | VerifyTest.optionValidation |  |
| DC-149 | PORTED | VerifyTest.optionValidation |  |
| DC-150 | PORTED | VerifyTest.optionValidation |  |
| DC-151 | PORTED | VerifyTest.typeMetadata |  |
| DC-152 | PORTED | VerifyTest.typeMetadata |  |
| DC-153 | PORTED | VerifyTest.typeMetadata |  |
| DC-154 | PORTED | VerifyTest.typeMetadata |  |
| DC-155 | PORTED | VerifyTest.typeMetadata |  |
| DC-156 | PORTED | VerifyTest.typeMetadata |  |
| DC-157 | PORTED | VerifyTest.typeMetadata |  |
| DC-158 | PORTED | VerifyTest.typeMetadata |  |
| DC-159 | PORTED | VerifyTest.typeMetadata |  |
| DC-160 | PORTED | VerifyTest.typeMetadata |  |
| DC-161 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-162 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-163 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-165 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-166 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-167 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-168 | PORTED | issuermeta.IssuerMetadataTest | interrupt; Java has no context argument |
| DC-169 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-170 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-171 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-172 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-173 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-174 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-175 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-176 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-177 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-178 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-179 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-180 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-181 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-182 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-183 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-184 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-185 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-186 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-187 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-188 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-189 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-190 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-191 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-192 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-193 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-194 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-195 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-196 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-197 | PORTED | issuermeta.IssuerMetadataTest |  |
| DC-198 | PORTED | internal.InternalsTest.trustList, IssuerMetadataTest |  |
| DC-199 | PORTED | internal.InternalsTest.trustList, IssuerMetadataTest |  |
| DC-200 | PORTED | internal.InternalsTest.trustList, IssuerMetadataTest |  |
| DC-201 | PORTED | internal.InternalsTest.trustList, IssuerMetadataTest |  |
| DC-202 | PORTED | internal.InternalsTest.trustList, IssuerMetadataTest |  |
| DC-203 | PORTED | internal.InternalsTest.trustList, IssuerMetadataTest |  |
| DC-248 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-249 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-250 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-251 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-252 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-253 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-254 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-255 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-256 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-257 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-258 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-259 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-260 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-261 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-262 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-263 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-264 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-265 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-266 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-267 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-268 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-269 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-270 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-271 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-272 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-273 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-274 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-275 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-276 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-277 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-278 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-279 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-280 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-281 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-282 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-283 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-284 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-285 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-286 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-287 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-288 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-289 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-290 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-291 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-292 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-293 | PORTED | statuslist.StatusListCheckerTest | shared BudgetCache, exercised in IssuerMetadataTest.cacheBudget |
| DC-294 | PORTED | statuslist.StatusListCheckerTest |  |
| DC-295 | PORTED | statuslist.StatusListCheckerTest | StatusListChecker re-reads the cache under the decode slot; only the sequential order is tested |
| DC-296 | PORTED | typemeta.TypeMetadataTest |  |
| DC-297 | PORTED | typemeta.TypeMetadataTest |  |
| DC-298 | PORTED | typemeta.TypeMetadataTest |  |
| DC-299 | PORTED | typemeta.TypeMetadataTest |  |
| DC-300 | PORTED | typemeta.TypeMetadataTest |  |
| DC-301 | PORTED | typemeta.TypeMetadataTest |  |
| DC-302 | PORTED | typemeta.TypeMetadataTest |  |
| DC-303 | PORTED | typemeta.TypeMetadataTest |  |
| DC-304 | PORTED | typemeta.TypeMetadataTest |  |
| DC-305 | PORTED | typemeta.TypeMetadataTest |  |
| DC-306 | PORTED | typemeta.TypeMetadataTest |  |
| DC-307 | PORTED | typemeta.TypeMetadataTest |  |
| DC-308 | PORTED | typemeta.TypeMetadataTest |  |
| DC-309 | PORTED | typemeta.TypeMetadataTest |  |
| DC-310 | PORTED | typemeta.TypeMetadataTest |  |
| DC-311 | PORTED | typemeta.TypeMetadataTest |  |
| DC-312 | PORTED | typemeta.TypeMetadataTest |  |
| DC-313 | PORTED | typemeta.TypeMetadataTest |  |
| DC-314 | PORTED | typemeta.TypeMetadataTest |  |
| DC-315 | PORTED | typemeta.TypeMetadataTest |  |
| DC-316 | PORTED | typemeta.TypeMetadataTest |  |
| DC-317 | PORTED | typemeta.TypeMetadataTest |  |
| DC-318 | PORTED | typemeta.TypeMetadataTest |  |
| DC-319 | PORTED | typemeta.TypeMetadataTest |  |
| DC-320 | PORTED | typemeta.TypeMetadataTest |  |
| DC-321 | PORTED | typemeta.TypeMetadataTest |  |
| DC-322 | PORTED | internal.InternalsTest.integrity |  |
| DC-323 | PORTED | internal.InternalsTest.integrity |  |
| DC-324 | PORTED | internal.InternalsTest.integrity |  |
| DC-325 | PORTED | internal.InternalsTest.integrity |  |
| DC-326 | PORTED | internal.InternalsTest.integrity |  |
| DC-327 | PORTED | typemeta.TypeMetadataTest |  |
| DC-328 | PORTED | typemeta.TypeMetadataTest |  |
| DC-329 | PORTED | typemeta.TypeMetadataTest |  |
| DC-330 | PORTED | typemeta.TypeMetadataTest |  |
| DC-331 | PORTED | typemeta.TypeMetadataTest |  |
| DC-332 | PORTED | typemeta.TypeMetadataTest |  |
| DC-333 | PORTED | typemeta.TypeMetadataTest |  |
| DC-334 | PORTED | typemeta.TypeMetadataTest |  |
| DC-335 | PORTED | typemeta.TypeMetadataTest |  |
| DC-336 | PORTED | typemeta.TypeMetadataTest |  |
| DC-337 | PORTED | typemeta.TypeMetadataTest |  |
| DC-338 | PORTED | typemeta.TypeMetadataTest |  |
| DC-339 | PORTED | typemeta.TypeMetadataTest |  |
| DC-340 | PORTED | typemeta.TypeMetadataTest |  |
| DC-341 | PORTED | typemeta.TypeMetadataTest |  |
| DC-342 | PORTED | typemeta.TypeMetadataTest |  |
| DC-343 | PORTED | typemeta.TypeMetadataTest |  |
| DC-344 | PORTED | typemeta.TypeMetadataTest |  |
| DC-345 | PORTED | typemeta.TypeMetadataTest |  |
| DC-346 | PORTED | typemeta.TypeMetadataTest |  |
| DC-347 | PORTED | typemeta.TypeMetadataTest | cancel is thread interrupt; Java has no context argument |
| DC-348 | PORTED | internal.InternalsTest |  |
| DC-349 | SAME | internal.InternalsTest | RemoteContextLoader.isPublic already has the Go block list; InternalsTest.blockedAddresses |
| DC-350 | SAME | internal.InternalsTest | RemoteContextLoader.isPublic; InternalsTest.blockedAddresses |
| DC-351 | SAME | internal.InternalsTest | PinnedHttp never uses a proxy |
| DC-352 | PORTED | internal.InternalsTest | unlike Go, a host java.net.URI cannot parse (e.g. with "_") is also refused |
| DC-353 | PORTED | internal.InternalsTest |  |
| DC-354 | PORTED | internal.InternalsTest |  |
| DC-355 | PORTED | internal.InternalsTest |  |
| DC-356 | PORTED | internal.InternalsTest |  |
| DC-357 | PORTED | internal.InternalsTest |  |
| DC-358 | PORTED | internal.InternalsTest |  |
| DC-359 | PORTED | internal.InternalsTest |  |
| DC-360 | PORTED | internal.InternalsTest |  |
| DC-361 | PORTED | internal.InternalsTest |  |
| DC-362 | PORTED | internal.InternalsTest |  |
| DC-363 | PORTED | internal.InternalsTest |  |
| DC-364 | PORTED | internal.InternalsTest |  |
| DC-365 | PORTED | internal.InternalsTest |  |
| DC-366 | PORTED | internal.InternalsTest |  |
| DC-367 | PORTED | internal.InternalsTest |  |
| DC-368 | PORTED | internal.InternalsTest |  |
