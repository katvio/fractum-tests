# The campaign image: fractum's test image (release image + pytest, hypothesis,
# fractum's tests), plus pycryptodome for clean_room and the campaign's tests.
# run.sh builds TESTS_IMAGE from the fractum commit under campaign.
ARG TESTS_IMAGE=fractum-tests:campagne
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS deps
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary :all: --target /campdeps -r /tmp/requirements.txt

FROM ${TESTS_IMAGE}
COPY --from=deps /campdeps /campdeps
COPY --chown=fractumuser bip39-english.txt /campagne/bip39-english.txt
COPY --chown=fractumuser tests/ /campagne/tests/
ENV PYTHONPATH=/pytest:/campdeps
WORKDIR /app
ENTRYPOINT ["python3", "-m", "pytest", "-p", "no:cacheprovider", "-rA", "--tb=short"]
CMD ["/campagne/tests"]
