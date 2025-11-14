package com.kh.start.comment.model.service;

import java.util.List;

import com.kh.start.auth.model.vo.CustomUserDetails;
import com.kh.start.comment.model.dto.CommentDTO;
import com.kh.start.comment.model.vo.CommentVO;

public interface CommentService {
	
	// Insert
	CommentVO save(CommentDTO comment, CustomUserDetails userDetails);
	
	// Select
	List<CommentDTO> findAll(Long boardNo);

}
