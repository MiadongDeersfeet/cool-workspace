package com.kh.start.token.util;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;

@Slf4j
@Component
public class JwtUtil {
	// 토큰을 만들어내는 기능들을 가지고 있을 클래스

	// application.yml
	// 애플리케이션 설정파일에 정의된 속성의 값들을 클래스 내부에서 불러서 사용하고 싶다!
	
	@Value("${jwt.secret}") //롬복 아니고 스프링프레임워크빈즈의 밸류입니다.
	private String secretKey;
	private SecretKey key;
	// 이닛 메소드에서 스트링 스크릿키를 가지고 시크릿키타입의 키를 만들어보겠습니다.
	@PostConstruct // 빈이 생성되고 의존성주입이 완료된 후 메소드를 실행하겠다는 의미입니다.
	public void init() {
		log.info("{}", secretKey);
		byte[] arr = Base64.getDecoder().decode(secretKey); // 바이트형 배열을 가지고 key 를 만들어 줘야 한다 ?
		this.key = Keys.hmacShaKeyFor(arr);
	}
	
	public String getAccessToken(String username) {
		
		return Jwts.builder().subject(username) // 사용자 아이디 
											   .issuedAt(new Date()) // 발급일 -- import util.Date
											   .expiration(new Date(System.currentTimeMillis() + (1000 * 60 * 60 * 24))) // 만료일
											   .signWith(key) // 서명
											   .compact();
	}
	
	public String getRefreshToken(String username) {
		
		return Jwts.builder() 
			                 .subject(username)
			                 .issuedAt(new Date())
//			                 .expiration(new Date(System.currentTimeMillis() + (1000 * 60 * 60 * 24)))
//			                 .expiration(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toMillis(10)))
	 	                     .expiration(Date.from(Instant.now().plus(Duration.ofDays(3)))) // 제일 깔끔하네^_^ 리프레쉬는 일반적으로 28일 줍니다.
			                 .signWith(key)
			                 .compact();
	}
	
	public Claims parseJwt(String token) { // 이 메소드를 호출하면 Jwt 필터에서 1, 2번 토큰 검증되는 겁니다.
		return Jwts.parser()
				   .verifyWith(key)
				   .build() 
				   .parseSignedClaims(token) 
				   .getPayload();
	}
}
