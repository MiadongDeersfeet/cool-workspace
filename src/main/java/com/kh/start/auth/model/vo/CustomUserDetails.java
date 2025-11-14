package com.kh.start.auth.model.vo;

import java.util.Collection;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import lombok.Builder;
import lombok.Getter;
import lombok.ToString;
import lombok.Value;

@Value // VO는 Value를 달아주면 좋아요. 알차게 알려드립니다~! -> Getter, ToString 포함해줘 -> Setter는 안만들어줘 -> 매개변수 생성자, 게터, 투스트링, 해쉬코드, 이퀄
       // AllArgsConstructor, Getter, ToString, equals, hashCod
@Builder
public class CustomUserDetails implements UserDetails {
	private String username; // MEMBER_ID 컬럼값 담는 용도
	private String password;
	private String memberName; // MEMBER_NAME
	private Collection<? extends GrantedAuthority> authorities;

}
