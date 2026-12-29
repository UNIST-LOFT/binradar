build:
	cd ../.. && git submodule sync --recursive && git submodule update --init --recursive
	docker build -t ercoppa/fuzzolic-runner-v1:ubuntu2004 -f ./Dockerfile.Ubuntu2004 ../../

push:
	docker push ercoppa/fuzzolic-runner-v1:ubuntu2004
